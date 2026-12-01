//! The binder of a UDP instance bound to an interface (`udp.interface`).
//!
//! The instance comes up whether or not its interface exists: a missing
//! interface is a state it waits out, as an Ethernet transport's is, not a
//! start failure. One task per such instance, alive from start to stop,
//! watches the interface: it binds a socket when the interface appears, and
//! drops the socket when the interface goes away, is replaced by another of
//! the same name (a new index), or the socket's receive loop dies, binding
//! again as soon as the interface is there. Each change is published on the
//! node's presence channel, so node health reads `Degraded` while the
//! instance has no socket, and the node withdraws the peers it reached
//! through it.
//!
//! The watch is the Ethernet binder's: a link-event source where the host
//! has one, and a one-second poll in any case. Presence is the interface
//! existing; a socket bound to a device that is down is still bound.

use super::binding::{Buffers, Opener};
use crate::transport::presence::bind_backoff;
use crate::transport::watcher::LinkWatcher;
use crate::transport::{PresenceTx, TransportError, TransportPresence};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tracing::{debug, error, info, warn};

#[cfg(all(test, target_os = "linux"))]
#[path = "tests/binder.rs"]
mod tests;

/// The poll interval, and the backstop under a link-event source.
const WATCH_INTERVAL: Duration = Duration::from_secs(1);

/// What the binder task needs.
pub(super) struct Binder {
    /// Opens a socket and holds it in the instance's binding.
    pub(super) opener: Opener,
    /// The address the instance binds to.
    pub(super) bind_addr: SocketAddr,
    /// The interface it binds to.
    pub(super) interface: String,
    /// Where presence edges go; `None` reports nothing.
    pub(super) presence_tx: Option<PresenceTx>,
    /// Set when the instance stops; the binder publishes no socket after it.
    pub(super) shutdown: Arc<AtomicBool>,
}

impl Binder {
    /// Whether the interface exists now.
    pub(super) fn present(&self) -> bool {
        super::io::interface_index(&self.interface).is_some()
    }

    /// Publish a presence edge. Returns the edge still owed when the channel
    /// was full, for the caller to retry; health is a level, so a later edge
    /// supersedes it.
    #[must_use]
    pub(super) fn publish(&self, present: bool) -> Option<bool> {
        let tx = self.presence_tx.as_ref()?;
        match tx.try_send(TransportPresence {
            transport_id: self.opener.transport_id,
            present,
            health_relevant: true,
        }) {
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => Some(present),
            _ => None,
        }
    }

    /// Log, once, that the interface was missing at start.
    pub(super) fn log_absent(&self) {
        info!(
            transport_id = %self.opener.transport_id,
            interface = %self.interface,
            "UDP interface absent; waiting for it to appear"
        );
    }

    /// Why the socket held now must be dropped, or `None` while it is good:
    /// its interface is gone, replaced by another of the same name, or its
    /// receive loop has ended.
    fn detach_reason(&self, bound_index: Option<u32>) -> Option<&'static str> {
        match super::io::interface_index(&self.interface) {
            None => Some("interface gone"),
            Some(now) if bound_index != Some(now) => Some("interface replaced"),
            Some(_) if !self.opener.binding.alive() => Some("socket died"),
            Some(_) => None,
        }
    }
}

/// Watch the interface for the instance's life. `unpublished` is the start
/// edge still owed, if the channel refused it.
pub(super) async fn run(binder: Arc<Binder>, mut unpublished: Option<bool>) {
    let watcher = LinkWatcher::new();
    let mut ticker = tokio::time::interval(WATCH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick is immediate, and start has just looked.
    ticker.tick().await;
    let id = binder.opener.transport_id;
    debug!(
        transport_id = %id,
        interface = %binder.interface,
        event_driven = watcher.is_event_driven(),
        "UDP interface binder started"
    );
    let mut attempts = 0u32;
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = watcher.changed() => {}
        }
        if let Some(pending) = unpublished {
            unpublished = binder.publish(pending);
        }
        if let Some(bound) = binder.opener.binding.get() {
            let Some(reason) = binder.detach_reason(bound.if_index) else {
                continue;
            };
            drop(bound);
            if let Some(task) = binder.opener.binding.clear() {
                let _ = task.await;
            }
            warn!(
                transport_id = %id,
                interface = %binder.interface,
                reason,
                "UDP interface detached"
            );
            unpublished = binder.publish(false);
        }
        if !binder.present() {
            continue;
        }
        match binder.opener.bind(binder.bind_addr) {
            Ok(_) => {
                if binder.shutdown.load(Ordering::SeqCst) {
                    binder.opener.binding.clear();
                    return;
                }
                attempts = 0;
                info!(
                    transport_id = %id,
                    interface = %binder.interface,
                    local_addr = ?binder.opener.binding.get().map(|b| b.local_addr),
                    "UDP interface bound"
                );
                unpublished = binder.publish(true);
            }
            // Gone again between the look and the bind: the next tick looks
            // again, with no backoff.
            Err(_) if !binder.present() => {}
            Err(e) => {
                attempts = attempts.saturating_add(1);
                if attempts == 1 {
                    error!(
                        transport_id = %id,
                        interface = %binder.interface,
                        error = %e,
                        "UDP interface is present but will not bind; retrying"
                    );
                }
                tokio::time::sleep(bind_backoff(attempts)).await;
            }
        }
    }
}

/// Bind at start if the interface is there. Returns the kernel's buffer
/// sizes when bound, `None` when the interface is missing, and the error of a
/// bind that failed on a present interface, which fails the start.
pub(super) fn bind_at_start(binder: &Binder) -> Result<Option<Buffers>, TransportError> {
    if !binder.present() {
        return Ok(None);
    }
    match binder.opener.bind(binder.bind_addr) {
        Ok(buffers) => Ok(Some(buffers)),
        Err(_) if !binder.present() => Ok(None),
        Err(e) => Err(e),
    }
}
