//! Lifecycle for per-peer connected UDP sockets.
//!
//! Tick-driven, idempotent, **on by default** for established UDP peers on
//! Linux and macOS:
//!
//! - **Tick-driven:** every node tick, scan established UDP peers
//!   that don't yet have a connected socket installed and try to
//!   open one. No need to thread an activation call through every
//!   handshake-completion code path.
//! - **Idempotent:** if `peer.connected_udp()` is already `Some`,
//!   skip. Replaces stale sockets lazily by clearing them on
//!   address change from elsewhere (see
//!   `clear_connected_udp_for_peer`).
//! - **Closed at a stop:** `close_udp_sockets` closes every peer's socket
//!   and waits for it and for the listen socket, so the listen port is free
//!   for the node's next start.
//!
//! Implementation note: only the **listen socket → wildcard** demux
//! path delivers the very first packets of a session (handshakes).
//! Once the peer's session is established, Linux/macOS install the connected
//! socket; from that moment on the kernel routes that peer's traffic
//! to it (most-specific 5-tuple match wins under `SO_REUSEPORT`), and
//! the drain thread feeds the existing `packet_tx` just like the
//! wildcard listen socket does. The rx_loop dispatch sees no
//! difference.
//!
//! macOS originally defaulted to the wildcard UDP socket because early
//! Darwin tests found liveness regressions under load. Later testing
//! showed the problem was mismatched listener/peer `SO_REUSE*` state:
//! with the live listener and connected sibling in the same reuse group,
//! the connected `send(2)` path improves the MacBook Wi-Fi sender case
//! and is now the default. Operators can still disable it with
//! `FIPS_MACOS_CONNECTED_UDP=0` or `FIPS_CONNECTED_UDP=0` for A/B tests.

use crate::node::Node;
#[cfg(all(test, unix))]
use crate::node::order::Mark;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::transport::TransportHandle;
use fips_core::identity::NodeAddr;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use portable_atomic::{AtomicU64, Ordering::Relaxed};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use tracing::debug;
#[cfg(unix)]
use tracing::warn;

/// How long a stopping node waits for its UDP sockets to close.
#[cfg(unix)]
const CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

impl Node {
    /// Tick-driven activation of per-peer connected UDP sockets.
    /// Scans established UDP peers that don't yet have a connected
    /// socket and opens one. No-op when there are no eligible peers
    /// (e.g. only non-UDP transports). Enabled on Linux and macOS:
    /// both kernels route a matching peer 5-tuple to the connected
    /// socket when it shares the wildcard listen port via SO_REUSEPORT.
    /// Only compiled on Linux/macOS — the sole caller (the rx_loop tick) is
    /// gated the same way, so on other targets (android) there is nothing to do.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(in crate::node) async fn activate_connected_udp_sessions(&mut self) {
        {
            if !connected_udp_enabled() {
                return;
            }

            // Collect candidate NodeAddrs first so we can iterate
            // without holding the &mut on self.peers across awaits.
            let candidates: Vec<NodeAddr> = self
                .peers
                .iter()
                .filter_map(|(addr, peer)| {
                    let has_session = peer.noise_session().is_some();
                    let has_transport = peer.transport_id().is_some();
                    let has_addr = peer.current_addr().is_some();
                    let already_active = peer.connected_udp().is_some();
                    if has_session && has_transport && has_addr && !already_active {
                        Some(*addr)
                    } else {
                        None
                    }
                })
                .collect();
            for addr in candidates {
                if let Err(e) = self.activate_connected_udp_for_peer(&addr).await {
                    static FAILURES: AtomicU64 = AtomicU64::new(0);
                    crate::perf_profile::record_event(
                        crate::perf_profile::Event::ConnectedUdpActivationFailed,
                    );
                    let n = FAILURES.fetch_add(1, Relaxed);
                    if n < 8 || n.is_multiple_of(1000) {
                        warn!(peer = %addr, error = %e, failures = n + 1, "connected UDP activation deferred");
                    } else {
                        debug!(peer = %addr, error = %e, "connected UDP activation deferred");
                    }
                }
            }
        }
    }

    /// Open the connected UDP socket + spawn its drain thread for
    /// one peer. Idempotent — re-checks the eligibility conditions
    /// inside the &mut so a race with peer drop doesn't install on a
    /// freshly-removed peer. Returns `Ok(())` on success or if the
    /// peer is no longer eligible (treated as benign).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    async fn activate_connected_udp_for_peer(
        &mut self,
        node_addr: &NodeAddr,
    ) -> Result<(), String> {
        // Read-only pass: figure out which transport + remote addr we need.
        let (transport_id, peer_transport_addr) = {
            let Some(peer) = self.peers.get(node_addr) else {
                return Ok(());
            };
            if peer.connected_udp().is_some() {
                return Ok(()); // already activated
            }
            let Some(tid) = peer.transport_id() else {
                return Ok(());
            };
            let Some(addr) = peer.current_addr().cloned() else {
                return Ok(());
            };
            (tid, addr)
        };

        // Resolve the peer's TransportAddr → kernel SocketAddr via
        // the UDP transport's DNS cache. This may await on a DNS
        // lookup the very first time we see a hostname; subsequent
        // calls hit the cache.
        let (
            peer_socket_addr,
            local_addr,
            recv_buf,
            send_buf,
            interface,
            mtu,
            packet_tx,
            stats,
            classifier,
        ) = {
            let Some(transport) = self.runtime.transports.get(&transport_id) else {
                return Ok(());
            };
            let udp = match transport {
                TransportHandle::Udp(u) => u,
                _ => return Ok(()), // not a UDP transport — feature N/A
            };
            let peer_sa = udp
                .resolve_for_off_task(&peer_transport_addr)
                .await
                .map_err(|e| format!("address resolve: {e}"))?;
            let local = udp
                .local_addr()
                .ok_or_else(|| "udp transport not started".to_string())?;
            let recv_buf = udp.recv_buf_size();
            let send_buf = udp.send_buf_size();
            let interface = udp.interface().map(str::to_string);
            let tx = udp.clone_packet_tx();
            let mtu = crate::transport::Transport::mtu(udp);
            (
                peer_sa,
                local,
                recv_buf,
                send_buf,
                interface,
                mtu,
                tx,
                udp.stats().clone(),
                udp.classifier(),
            )
        };

        // Open the connected socket on the kernel side, then adopt the
        // fd into the owning handle.
        let owned = crate::transport::udp::open_connected_fd(
            local_addr,
            peer_socket_addr,
            recv_buf,
            send_buf,
            interface.as_deref(),
        )
        .map_err(|e| format!("open_connected_fd: {e}"))?;
        let socket = std::sync::Arc::new(crate::transport::udp::ConnectedPeerSocket::from_fd(
            owned,
            peer_socket_addr,
            local_addr,
        ));
        self.runtime.transports.watch_socket(socket.watch());

        // Spawn the drain thread. It feeds `packet_tx`, counts into the
        // transport's stats and applies the transport's datagram
        // classifier exactly like the wildcard listen socket, so rx_loop
        // dispatches identically.
        let drain = crate::transport::udp::PeerRecvDrain::spawn(
            socket.clone(),
            transport_id,
            peer_socket_addr,
            mtu,
            packet_tx,
            stats,
            classifier,
        )
        .map_err(|e| format!("PeerRecvDrain::spawn: {e}"))?;

        // Install on the peer, idempotent re-check.
        if let Some(peer) = self.peers.get_mut(node_addr) {
            if peer.connected_udp().is_some() {
                // Lost the race — somebody else activated us first.
                // Drop the new socket + drain so we don't leak.
                drop(drain);
                drop(socket);
                return Ok(());
            }
            peer.set_connected_udp(socket, drain);
            crate::perf_profile::record_event(crate::perf_profile::Event::ConnectedUdpInstalled);
            debug!(
                peer = %self.peer_display_name(node_addr),
                peer_addr = %peer_socket_addr,
                "connected UDP socket installed"
            );
        } else {
            // Peer disappeared between read-only pass and now.
            drop(drain);
            drop(socket);
        }
        Ok(())
    }

    /// Clear the per-peer connected UDP socket + drain for a peer.
    /// Called when a peer's address changes (`clear_udp` in
    /// `settle/exec/mod.rs`) and after a host network change
    /// (`handlers/netmon.rs`). The drain thread exits
    /// via self-pipe; the kernel fd closes when the last `Arc`
    /// drops.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[allow(dead_code)] // called from settle/exec/mod.rs and handlers/netmon.rs
    pub(in crate::node) fn clear_connected_udp_for_peer(&mut self, node_addr: &NodeAddr) {
        if let Some(peer) = self.peers.get_mut(node_addr)
            && peer.connected_udp().is_some()
        {
            peer.clear_connected_udp();
            debug!(peer = %self.peer_display_name(node_addr), "connected UDP socket cleared");
        }
    }

    /// Clear every peer's connected UDP sockets and wait until every UDP
    /// socket the node had is closed, for a node that is stopping. An open
    /// one holds the listen port: the listen socket takes its reuse flags
    /// only after its own bind, so the next start could not bind the same
    /// port.
    ///
    /// Letting go of a socket does not close it at once. An encrypt worker may
    /// still have a send queued, which holds the listen socket and the peer's
    /// connected socket, and a connected socket's drain thread is detached.
    /// They end by themselves once the transports and the packet channel are
    /// gone, so this is called after those, and gives up after [`CLOSE_WAIT`].
    /// The peer may be gone before its socket is, so the wait is on the list
    /// kept beside the transports and not on the sockets cleared here.
    #[cfg(unix)]
    pub(in crate::node) async fn close_udp_sockets(&mut self) {
        mark!(Mark::CloseUdp);
        // The peers stay in the table across a stop, with their sockets.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        for peer in self.peers.values_mut() {
            peer.release_sockets();
        }
        let mut open = self.runtime.transports.take_sockets();
        let deadline = tokio::time::Instant::now() + CLOSE_WAIT;
        loop {
            open.retain(|socket| socket.strong_count() > 0);
            if open.is_empty() {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                warn!(
                    sockets = open.len(),
                    "UDP sockets still open after the stop; starting this node again on the same port may fail"
                );
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }

    /// No-op stand-in on targets other than Linux and macOS.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[allow(dead_code)] // its callers are compiled only on Linux and macOS
    pub(in crate::node) fn clear_connected_udp_for_peer(&mut self, _node_addr: &NodeAddr) {}
}

#[cfg(target_os = "linux")]
fn connected_udp_enabled() -> bool {
    env_flag("FIPS_CONNECTED_UDP").unwrap_or(true)
}

#[cfg(target_os = "macos")]
fn connected_udp_enabled() -> bool {
    env_flag("FIPS_MACOS_CONNECTED_UDP")
        .or_else(|| env_flag("FIPS_CONNECTED_UDP"))
        .unwrap_or(true)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn env_flag(name: &str) -> Option<bool> {
    let value = std::env::var(name).ok()?;
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}
