//! RX event loop and packet dispatch.

use crate::control::{ControlSocket, commands};
use crate::node::diag;
#[cfg(test)]
use crate::node::order::{Arm, Lent, Mark};
use crate::node::reject::{RejectReason, TransportReject};
use crate::node::runtime::MismatchEvidence;
use crate::node::{Node, NodeError};
use crate::proto::fmp::wire::{
    COMMON_PREFIX_SIZE, CommonPrefix, FMP_VERSION, PHASE_ESTABLISHED, PHASE_MSG1, PHASE_MSG2,
    expected_payload_len,
};
use crate::transport::ReceivedPacket;
use std::net::SocketAddr;
use std::time::Instant;
use tracing::{debug, info, warn};

/// Inside the packet_rx burst drain, run a fallback drain every
/// N packets so bounced FMP plaintexts can't sit behind a full
/// 256-packet UDP burst. Used on unix; on Windows the decrypt-worker
/// pool isn't spawned so the fallback channel is always empty —
/// hold the constants at module scope anyway so the burst-loop
/// dispatch in `run_rx_loop` doesn't need a `#[cfg]` on every site.
const FALLBACK_INTERLEAVE_EVERY: usize = 32;
/// How many fallback events to drain per interleave step. Bounded so
/// the inner loop can keep making forward progress on packet_rx.
#[cfg(unix)]
const FALLBACK_INTERLEAVE_BUDGET: usize = 32;
/// Items the loop handles in its burst arms, counted across rounds, before it
/// gives the runtime thread back. One burst's cap.
const YIELD_AFTER: usize = 256;

impl Node {
    /// Run the receive event loop.
    ///
    /// Processes packets from all transports, dispatching based on
    /// the phase field in the 4-byte common prefix:
    /// - Phase 0x0: Encrypted frame (session data)
    /// - Phase 0x1: Handshake message 1 (initiator -> responder)
    /// - Phase 0x2: Handshake message 2 (responder -> initiator)
    ///
    /// Also processes outbound IPv6 packets from the TUN reader for session
    /// encapsulation and routing through the mesh.
    ///
    /// Also processes DNS-resolved identities for identity cache population.
    ///
    /// Also runs a periodic tick (1s) to clean up stale handshake connections
    /// that never received a response. This prevents resource leaks when peers
    /// are unreachable.
    ///
    /// This method takes ownership of the packet_rx channel and runs
    /// until the channel is closed (typically when stop() is called).
    ///
    /// The node's local sockets (control, the IPv6 adapter's status socket
    /// and the native API) are bound here and end with the loop; see
    /// [`Node::run_rx_loop_with_shutdown`] for how to stop a node and start
    /// another on the same runtime.
    pub async fn run_rx_loop(&mut self) -> Result<(), NodeError> {
        // No shutdown observer → today's infinite loop, byte-identical. All
        // existing callers/tests use this; `pending()` never fires, so the
        // shutdown/deadline arms below stay permanently disabled.
        self.run_rx_loop_with_shutdown(std::future::pending()).await
    }

    /// The rx event loop, which serves until `shutdown` fires and then drains
    /// **in place** before returning.
    ///
    /// The channel receivers are moved into this frame's locals and live across
    /// both serve and drain, so — unlike a `select!`-cancelled loop — they are
    /// never destructively dropped mid-flight; they are released only on clean
    /// exit, after which teardown does not need them.
    ///
    /// - While serving (`drain_deadline == None`) the loop is behaviorally
    ///   identical to before: the shutdown arm, the deadline arm, and the
    ///   peers-empty early-exit are all guarded off, so the hot per-packet path
    ///   and the `biased` order of the real arms are unchanged.
    /// - When `shutdown` fires, the loop calls [`Node::enter_drain`] once
    ///   (broadcast Disconnect, gate the reconciler off) and arms the bounded
    ///   deadline, then keeps servicing inbound/tick/peer-removal until all
    ///   peers clear or the deadline elapses, then returns. The caller
    ///   ([`Node::finish_shutdown`]) closes the window and tears down.
    ///
    /// The loop binds the node's local sockets (the control socket, the IPv6
    /// adapter's status socket beside it, and the native API socket, each
    /// when enabled) and ends them when it returns: it waits until each
    /// accept loop is gone and its socket file removed, so a node started
    /// next on the same runtime can bind the same paths. Dropping this future
    /// instead only aborts the accept loops, without waiting, and a bind that
    /// follows at once can still find a path in use until the runtime has
    /// run the aborted tasks down. To restart on the same runtime, fire
    /// `shutdown` and let the loop return. Connections a socket has already
    /// accepted are not ended with it.
    pub async fn run_rx_loop_with_shutdown(
        &mut self,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> Result<(), NodeError> {
        tokio::pin!(shutdown);
        // `None` = serving; `Some(deadline)` = draining (bounded window).
        let mut drain_deadline: Option<tokio::time::Instant> = None;
        let mut packet_rx = self
            .runtime
            .inlets
            .take_packets()
            .ok_or(NodeError::NotStarted)?;

        // Take the receiver of an app-owned TUN's packets, or create a dummy
        // channel that never produces messages (when the embedder owns no
        // TUN). Holding the sender prevents the channel from closing.
        let app_packets = self.runtime.adapter.ipv6tun_mut().app_packets();
        let (mut tun_outbound_rx, _tun_guard) = match app_packets {
            Some(rx) => (rx, None),
            None => {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                (rx, Some(tx))
            }
        };

        // Take the receiver of the IPv6 adapter's datagrams, or create a
        // dummy channel (when no start attached the adapter). Same pattern
        // as TUN outbound.
        let (mut datagram_rx, _datagram_guard) = match self.runtime.adapter.take_datagrams() {
            Some(rx) => (rx, None),
            None => {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                (rx, Some(tx))
            }
        };

        // Take the receiver of the keys the IPv6 adapter's DNS responder
        // learned, or create a dummy channel (when no start attached the
        // adapter). Same pattern as TUN outbound.
        let (mut learned_rx, _learned_guard) = match self.runtime.adapter.take_learned() {
            Some(rx) => (rx, None),
            None => {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                (rx, Some(tx))
            }
        };

        // Take the runtime child-liveness receiver, or a dummy channel (when the
        // node was seeded straight into Running without a start()). Holding the
        // dummy sender in the guard keeps the channel open. Same pattern as TUN
        // outbound / DNS identity.
        let (mut child_exit_rx, _child_exit_guard) = match self.runtime.inlets.take_exits() {
            Some(rx) => (rx, None),
            None => {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                (rx, Some(tx))
            }
        };

        // The IPv6 adapter's exit receiver, or a dummy channel: the same
        // pattern, for the same reason, as the child-liveness receiver above.
        let (mut exit_rx, _exit_guard) = match self.runtime.inlets.take_adapter_exits() {
            Some(rx) => (rx, None),
            None => {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                (rx, Some(tx))
            }
        };

        // Interface-presence receiver, or a dummy channel — same pattern and
        // same reason as the child-liveness receiver above.
        let (mut presence_rx, _presence_guard) = match self.runtime.inlets.take_presence() {
            Some(rx) => (rx, None),
            None => {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                (rx, Some(tx))
            }
        };

        let mut tick = tokio::time::interval(self.tick_period());
        // The links' path machines run on their own, faster tick, armed only
        // while some link has work, and a tick missed is skipped, not run
        // twice.
        let mut path_tick = tokio::time::interval(crate::node::handlers::path::PATH_TICK);
        path_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Kernel link events wake the carrier read between path ticks. Only a
        // node with multipath enabled watches them for this; it is built here,
        // inside the runtime, because the watcher needs one.
        let watch = crate::node::handlers::path::carrier_watch(self.config().node.path.enabled);
        // The encrypt workers' reports of unreachable sends, or a dummy
        // channel when no pool was started: the same pattern, for the same
        // reason, as the child-liveness receiver above.
        let (mut report_rx, _report_guard) = match self.runtime.pools.take_reports() {
            Some(rx) => (rx, None),
            None => {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                (rx, Some(tx))
            }
        };

        // Set up control socket channel
        let (control_tx, mut control_rx) =
            tokio::sync::mpsc::channel::<crate::control::ControlMessage>(32);

        // The local sockets' accept loops, ended when this loop returns so a
        // node started after this one on the same runtime can bind the same
        // paths.
        let mut listeners = super::listeners::Listeners::default();
        if self.config().node.control.enabled {
            let config = self.config().node.control.clone();
            // The IPv6 adapter answers for itself on its own socket beside
            // this one, bound under the same switch.
            listeners.hold(self.runtime.adapter.ipv6tun().serve_status());
            let tx = control_tx.clone();
            let read_handle = self.control_read_handle();
            listeners.hold(tokio::spawn(async move {
                match ControlSocket::bind(&config) {
                    Ok(socket) => {
                        socket.accept_loop(tx, read_handle).await;
                    }
                    Err(e) => {
                        warn!(error = %e, "Failed to bind control socket");
                    }
                }
            }));
        }
        #[cfg(test)]
        let lent = control_tx.clone();
        // Drop unused sender to avoid keeping channel open if control is disabled
        drop(control_tx);

        // Native datagram API socket. Experimental, off by default, and built
        // on Linux, FreeBSD and macOS: Windows has no way to pass a descriptor
        // between processes at all, which is the mechanism itself. Bound
        // synchronously so a bad path or a socket already in use is reported
        // here, before the node starts serving, rather than at whatever later
        // moment a spawned bind happened to run.
        // Two channels, as the TUN plane has: registrations go one way and are
        // rare, datagrams go the other and arrive in bursts. Keeping them apart
        // lets the data arm drain in batches without a registration waiting
        // behind a burst of traffic.
        let (native_out_tx, mut native_outbound_rx) =
            tokio::sync::mpsc::channel::<crate::native::link::Outbound>(1024);
        let _native_out_guard = native_out_tx.clone();
        let (mut native_rx, _native_guard) = {
            let (tx, rx) = tokio::sync::mpsc::channel::<crate::native::link::NativeMessage>(64);
            // The `cfg` sits on the binding rather than on the arm that drains
            // the receiver, because `tokio::select!` does not accept one. Where
            // there is no listener the channel exists and nothing ever sends,
            // and the guard keeps it open so the arm never sees a closed
            // receiver.
            #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]
            let guard = {
                let mut guard = Some(tx.clone());
                if self.config().node.native_api.enabled {
                    match crate::native::NativeApi::bind(&self.config().node.native_api) {
                        Ok(socket) => {
                            // The accept loop owns a sender, so the dummy guard
                            // is dropped: the channel closes when the last
                            // client task ends, not while one is still serving.
                            guard = None;
                            let npub = self.npub();
                            listeners.hold(tokio::spawn(socket.accept_loop(
                                tx,
                                native_out_tx.clone(),
                                npub,
                            )));
                        }
                        Err(e) => {
                            warn!(error = %e, "Failed to bind native API socket");
                        }
                    }
                }
                guard
            };
            #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
            let guard = Some(tx.clone());
            (rx, guard)
        };

        // A test reaches the control and native arms only through senders
        // this function makes. They are lent and gone before the first round,
        // so the channels close as they do outside tests.
        #[cfg(test)]
        crate::node::order::lend(Lent {
            control: lent,
            out: _native_out_guard.clone(),
            native: _native_guard.clone(),
        });

        // Transport-medium change receiver, or a dummy channel when detection
        // is disabled (or the node was seeded straight into Running without a
        // start()). Same guard pattern as TUN outbound and DNS identity: the
        // held sender keeps the channel open so the arm never sees it closed.
        let (mut netmon_rx, _netmon_guard) = match self.runtime.inlets.take_netmon() {
            Some(rx) => (rx, None),
            None => {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                (rx, Some(tx))
            }
        };

        // Decrypt-worker fallback receiver. The worker pushes each
        // authenticated FMP plaintext here so rx_loop can finish the
        // per-peer side-effects (stats, MMP, ECN, link dispatch).
        // Always declared so the `tokio::select!` arm doesn't need
        // a `cfg` (which the macro doesn't support); on Windows the
        // channel just never sees events.
        let (mut decrypt_fallback_rx, _decrypt_fallback_guard) = {
            #[cfg(unix)]
            {
                match self.runtime.pools.take_events() {
                    Some(rx) => (rx, None),
                    None => {
                        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                        (rx, Some(tx))
                    }
                }
            }
            #[cfg(not(unix))]
            {
                // On non-unix nothing ever sends, but the macro arm
                // still needs an existing rx. Keep the sender alive to
                // avoid the channel closing into an Err loop.
                let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<()>();
                (rx, Some(tx))
            }
        };

        info!("RX event loop started");
        // Optional per-stage perf profiler (FIPS_PERF=1). No-op otherwise.
        crate::perf_profile::maybe_spawn_reporter();
        // Ends with this loop.
        let _task_wait = super::wait::watch();
        // Items the burst arms have handled since the loop last yielded; read
        // after the select.
        let mut handled: usize = 0;

        loop {
            // Bounded drain mode: break as soon as all peers have cleared. In
            // normal mode (`None`) this short-circuits before touching
            // `self.peers`, so the loop is byte-identical.
            if drain_deadline.is_some() && self.peers.is_empty() {
                info!("Drain complete: all peers cleared, ending drain loop");
                break;
            }
            tokio::select! {
                biased;
                // Decrypt-worker fallback drains FIRST. Under sustained
                // inbound bursts the packet_rx drain (up to 256 packets)
                // can starve fallback work for tens of ms — TCP doesn't
                // tolerate that (late ACKs → dup-ACK fast retransmits →
                // cwnd collapse). Promoting fallback gives the kernel's
                // TCP machinery a fair chance to ACK in time.
                Some(event) = decrypt_fallback_rx.recv() => {
                    mark!(Mark::Arm(Arm::Fallback));
                    #[cfg(unix)]
                    {
                        self.process_decrypt_worker_event(event).await;
                        let mut drained = 0;
                        while drained < 255 {
                            match decrypt_fallback_rx.try_recv() {
                                Ok(ev) => {
                                    self.process_decrypt_worker_event(ev).await;
                                    drained += 1;
                                }
                                Err(_) => break,
                            }
                        }
                        handled += 1 + drained;
                    }
                    #[cfg(not(unix))]
                    let _ = event;
                }
                packet = packet_rx.recv() => {
                    mark!(Mark::Arm(Arm::Packets));
                    match packet {
                        Some(p) => self.process_packet(p).await,
                        None => break, // channel closed
                    }
                    // Drain remaining ready inbound packets in a tight loop
                    // before going back to select!: at line rate the kernel
                    // UDP queue typically has several datagrams available
                    // per wake. The cap bounds how long one round runs, and
                    // what it handles counts toward the yield after the select.
                    // It gives the later branches (tick, control) no turn:
                    // under `biased` they are reached only when this branch
                    // reads empty.
                    //
                    // **Interleave fallback drain** every N packets so
                    // bounced FMP plaintexts (heartbeats, post-FMP-
                    // decrypt forwarding payloads, control frames) don't
                    // sit in the fallback queue for a full 256-packet
                    // burst. Even with the priority-first ordering of
                    // the outer select!, once we're inside this inner
                    // loop only this interleave can free queued
                    // fallbacks. On multihop forwarding paths this is
                    // the difference between back-to-back encrypt-
                    // worker dispatches happening promptly vs piling up
                    // behind the rx burst.
                    let mut drained: usize = 1; // count the packet processed above
                    while drained < 256 {
                        if drained.is_multiple_of(FALLBACK_INTERLEAVE_EVERY) {
                            #[cfg(unix)]
                            {
                                let mut fb_drained = 0;
                                while fb_drained < FALLBACK_INTERLEAVE_BUDGET {
                                    match decrypt_fallback_rx.try_recv() {
                                        Ok(ev) => {
                                            self.process_decrypt_worker_event(ev).await;
                                            fb_drained += 1;
                                        }
                                        Err(_) => break,
                                    }
                                }
                                handled += fb_drained;
                            }
                        }
                        match packet_rx.try_recv() {
                            Ok(p) => {
                                self.process_packet(p).await;
                                drained += 1;
                            }
                            Err(_) => break,
                        }
                    }
                    handled += drained;
                    // Trailing fallback drain so the last bounced
                    // packets of the burst aren't held up by the
                    // next select! iteration.
                    #[cfg(unix)]
                    {
                        let mut fb_drained = 0;
                        while fb_drained < 256 {
                            match decrypt_fallback_rx.try_recv() {
                                Ok(ev) => {
                                    self.process_decrypt_worker_event(ev).await;
                                    fb_drained += 1;
                                }
                                Err(_) => break,
                            }
                        }
                        handled += fb_drained;
                    }
                }
                // Runtime child-liveness. Placed AFTER `packet_rx` so the hot
                // inbound path keeps its `biased` priority. A directly-observable
                // child (the mDNS/Nostr monitor) exited on its own; feed the
                // FSM, which republishes health (Degraded here — a Running node
                // always has ≥1 transport up). `on_child_exited` only ever emits
                // `PublishState`; other variants are ignored defensively.
                maybe_child = child_exit_rx.recv() => {
                    mark!(Mark::Arm(Arm::ChildExit));
                    if let Some(child) = maybe_child {
                        self.step_child_exited(child);
                        // A transport child exiting leaves the bound set, so
                        // it can be the one that was holding the node's egress
                        // MTU down. `is_bound()` is `is_operational()` plus the
                        // presence refinement, and this moves the first half.
                        self.refresh_tun_mss_ceiling();
                    }
                }
                // The IPv6 adapter's TUN threads and DNS task, reported on the
                // adapter's own channel and handled as the child each maps to.
                maybe_exit = exit_rx.recv() => {
                    mark!(Mark::Arm(Arm::AdapterExit));
                    if let Some(exit) = maybe_exit {
                        // The adapter takes back what the child published (the
                        // DNS responder's bound address) before health is
                        // republished, so nothing outside the node can observe
                        // an address the listener no longer answers on.
                        self.runtime.adapter.ipv6tun_mut().exited(exit);
                        // With a TUN thread gone the node has no TUN to warn
                        // for, so the IPv6-minimum warning is not judged again
                        // until a later start's TUN comes up.
                        if exit == crate::ipv6tun::lifecycle::Exit::Tun {
                            ordered!(Mark::Idle, self.runtime.adapter.mtu().idle_short());
                        }
                        self.step_child_exited(exit.into());
                        self.refresh_tun_mss_ceiling();
                    }
                }
                // Interface presence. An interface-bound transport's binder
                // reports attach and detach; the FSM folds it into health.
                // Unlike `ChildExited` this is reversible in both directions —
                // the interface coming back republishes `Running` — which is
                // the whole point of `Degraded` being a level rather than a
                // latch.
                maybe_presence = presence_rx.recv() => {
                    mark!(Mark::Arm(Arm::Presence));
                    if let Some(edge) = maybe_presence {
                        // Health is policy-filtered; the MTU floor below is
                        // not. An `optional` interface's absence is normal and
                        // must not move the node off `Full`, but it changes
                        // the bound set all the same.
                        if edge.health_relevant {
                            let child = crate::node::lifecycle::supervisor::Child::Transport(
                                edge.transport_id,
                            );
                            let event = if edge.present {
                                crate::node::lifecycle::supervisor::Event::ChildPresent { child }
                            } else {
                                crate::node::lifecycle::supervisor::Event::ChildAbsent { child }
                            };
                            let actions =
                                ordered!(Mark::Fsm("presence"), self.supervisor.fsm.step(event));
                            for action in actions {
                                if let crate::node::lifecycle::supervisor::Action::PublishState(
                                    ns,
                                ) = action
                                {
                                    ordered!(Mark::State(ns), self.supervisor.state = ns);
                                }
                            }
                        }
                        // The bound set just changed, so the node's egress MTU
                        // floor may have. Both directions: an interface that
                        // binds can be the narrow one, and one that detaches
                        // can be the reason the clamp was tight.
                        self.refresh_tun_mss_ceiling();

                        // A peer reachable only through an interface that has
                        // gone is not reachable. Withdraw it now rather than
                        // leaving the liveness reaper to notice up to
                        // `link_dead_timeout_secs` later, during which this
                        // node both drops transit traffic in silence and keeps
                        // advertising reachability it does not have.
                        //
                        // Not policy-filtered: whether an interface's absence
                        // is normal is a statement about node *health*, not
                        // about whether the routes over it still work.
                        //
                        // Every link's path machine hears both edges: a loss
                        // discards the paths on the interface, and a return
                        // releases the addresses held back on it.
                        let reaped =
                            self.path_presence(edge.transport_id, edge.present).await;
                        if reaped > 0 {
                            info!(
                                transport_id = %edge.transport_id,
                                peers = reaped,
                                "Withdrew peers whose interface went away"
                            );
                        }
                    }
                }
                Some(datagram) = datagram_rx.recv() => {
                    mark!(Mark::Arm(Arm::Datagrams));
                    // A name the DNS responder resolved is registered before
                    // any packet that follows it, though its arm comes later.
                    self.register_waiting(&mut learned_rx);
                    self.handle_datagram(datagram).await;
                    let mut drained = 0;
                    while drained < 256 {
                        match datagram_rx.try_recv() {
                            Ok(next) => {
                                self.register_waiting(&mut learned_rx);
                                self.handle_datagram(next).await;
                                drained += 1;
                            }
                            Err(_) => break,
                        }
                    }
                    handled += 1 + drained;
                }
                Some(ipv6_packet) = tun_outbound_rx.recv() => {
                    mark!(Mark::Arm(Arm::AppTun));
                    self.register_waiting(&mut learned_rx);
                    self.handle_app(&ipv6_packet).await;
                    let mut drained = 0;
                    while drained < 256 {
                        match tun_outbound_rx.try_recv() {
                            Ok(p) => {
                                self.register_waiting(&mut learned_rx);
                                self.handle_app(&p).await;
                                drained += 1;
                            }
                            Err(_) => break,
                        }
                    }
                    handled += 1 + drained;
                }
                Some(report) = learned_rx.recv() => {
                    mark!(Mark::Arm(Arm::Learned));
                    self.register_learned(report);
                }
                // A transport medium change (WLAN -> LAN -> 5G, a BLE adapter
                // arriving or leaving). Placed after the hot inbound path so
                // the `biased` priority of packet processing is unchanged; the
                // detector coalesces into a single-slot channel, so this arm
                // never sees a burst and needs no drain loop.
                Some(change) = netmon_rx.recv() => {
                    mark!(Mark::Arm(Arm::NetChange));
                    self.handle_net_change(change).await;
                }
                // Native API datagrams a client wrote to its descriptor. Drained
                // in a burst like the TUN arm, for the same reason: one wake-up
                // should clear what a client handed over, not one datagram.
                Some(out) = native_outbound_rx.recv() => {
                    mark!(Mark::Arm(Arm::NativeOut));
                    self.handle_native_outbound(out.key, out.peer, out.payload).await;
                    let mut drained = 0;
                    while drained < 256 {
                        match native_outbound_rx.try_recv() {
                            Ok(next) => {
                                self.handle_native_outbound(next.key, next.peer, next.payload).await;
                                drained += 1;
                            }
                            Err(_) => break,
                        }
                    }
                    handled += 1 + drained;
                }
                // Native API registry requests. Placed after the hot inbound
                // path so a burst of client registrations cannot delay packet
                // processing. No `cfg` here: `tokio::select!` does not accept
                // one, so the channel exists on every platform and only the
                // listener that feeds it is gated.
                Some(message) = native_rx.recv() => {
                    mark!(Mark::Arm(Arm::NativeRequest));
                    self.handle_native(message);
                }
                Some((request, response_tx)) = control_rx.recv() => {
                    mark!(Mark::Arm(Arm::Control));
                    // Only mutating COMMAND requests (`connect` / `disconnect`,
                    // the probe commands, `path_pin` / `path_unpin`) and
                    // `path_show`, which reads the live path machines the
                    // snapshot does not carry, reach the rx_loop now. Every
                    // pure-read `show_*` query is
                    // served off-loop from the read handle in the control accept
                    // task (`snapshot_dispatch`), so it never round-trips here —
                    // the data-plane dispatch path carries no `show_*` arm. A
                    // `show_*` that somehow arrives (none does) falls through to
                    // `commands::dispatch`, which returns "unknown command".
                    let response = commands::dispatch(
                        self,
                        &request.command,
                        request.params.as_ref(),
                    ).await;
                    let _ = response_tx.send(response);
                }
                _ = path_tick.tick(), if self.paths.armed() => {
                    mark!(Mark::Arm(Arm::PathTick));
                    self.path_tick().await;
                }
                _ = crate::node::handlers::path::changed(&watch), if watch.is_some() => {
                    mark!(Mark::Arm(Arm::Carrier));
                    self.read_carrier().await;
                }
                Some(report) = report_rx.recv() => {
                    mark!(Mark::Arm(Arm::Reports));
                    self.path_unreachable(report.transport, report.dest).await;
                }
                deadline = tick.tick() => {
                    mark!(Mark::Arm(Arm::Tick));
                    // Tick-body instrumentation. The gate is read ONCE per tick
                    // into `instr_on`, which is then passed explicitly to every
                    // `instr_step!` invocation — macro hygiene makes a call-site
                    // local invisible inside the macro body. With the
                    // `profiling` feature off, `gate()` is a `const fn`
                    // returning false and the macro is a pure pass-through, so
                    // the whole arm compiles to the uninstrumented sequence.
                    //
                    // `tick_entry` records how late this entry is against the
                    // deadline the interval scheduled it for. That is the
                    // measurement this instrumentation exists for: the arm is
                    // polled LAST under `biased;`, so the
                    // lateness IS the time it spent waiting behind the packet,
                    // TUN and control arms. `tick()` hands back its scheduled
                    // deadline, so this is a subtraction rather than a model.
                    // The whole-tick span below measures the body alone.
                    let instr_on = crate::instr::gate();
                    crate::instr::tick_entry(instr_on, deadline.into_std(), std::time::Instant::now());
                    self.tick(instr_on).await;
                    crate::instr::tick_gauges(instr_on, self.peers.len() as u64);
                }
                // Shutdown signal → enter the bounded drain in place, ONCE.
                // Gated on `is_none()` so it only fires while serving; after
                // entering drain the arm is disabled (the completed signal is
                // never polled again) and the deadline arm below bounds the
                // window. Placed after the real arms so their `biased` priority
                // is unchanged, and inert while serving with `pending()`.
                _ = &mut shutdown, if drain_deadline.is_none() => {
                    mark!(Mark::Arm(Arm::Shutdown));
                    self.enter_drain().await;
                    drain_deadline =
                        Some(tokio::time::Instant::now() + self.config().node.drain_timeout());
                }
                // Bounded drain deadline (drain mode only). Placed LAST so the
                // `biased` priority of the normal arms is unchanged, and gated
                // on `is_some()` so in normal mode the branch is disabled — the
                // future is created but never polled and never fires.
                _ = tokio::time::sleep_until(
                    drain_deadline.unwrap_or_else(tokio::time::Instant::now)
                ), if drain_deadline.is_some() => {
                    mark!(Mark::Arm(Arm::Deadline));
                    info!("Drain deadline elapsed, ending drain loop");
                    break;
                }
            }
            // Give the runtime thread back once the burst arms have handled
            // `YIELD_AFTER` items since the last yield, whichever rounds they
            // came in. An outside thread can keep a burst arm ready, and then
            // this task would return to the scheduler only when its
            // cooperative budget ran out, 128 rounds on, with every spawned
            // task waiting. A listen socket's reader is one, and a probe
            // waiting in its socket for that long falls behind the replay
            // window. The count is carried across rounds because a run of
            // bursts that each end short of the cap, with the arm ready again
            // at the next select, holds the thread as surely as one full burst
            // after another. So the bound is on items handled, not on any one
            // burst: between two yields an arm hands over at most
            // `YIELD_AFTER - 1` items and then one capped burst of 257, 512 in
            // all. At full rate that is one yield per 256 to 512 items. The
            // count is not cleared when the loop parks, which costs at most
            // one early yield after a park. This frees spawned tasks only: the
            // select's later arms still wait for the ready arm to read empty.
            if handled >= YIELD_AFTER {
                handled = 0;
                tokio::task::yield_now().await;
            }
        }

        info!("RX event loop stopped (channel closed)");
        listeners.end().await;
        Ok(())
    }

    /// One pass of the receive loop's timers, in their production order:
    /// the body of the loop's tick arm, timed as one whole-tick step.
    ///
    /// `instr_on` is the instrumentation gate, read once per tick by the
    /// caller. The path machines run on their own timer arm and are not part
    /// of this pass. Tests that drive a node on a frozen clock call this, so
    /// they run every timer the daemon runs, in its order. On the loopback
    /// transport `activate_connected_udp_sessions` finds no connected socket
    /// to activate and does nothing.
    pub(in crate::node) async fn tick(&mut self, instr_on: bool) {
        instr_step!(
            instr_on,
            crate::instr::Domain::Tick,
            crate::instr::Step::WholeTick,
            {
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::CheckTimeouts,
                    self.check_timeouts().await
                );
                // Discard flows the rx_loop announced and a listener's
                // own task never took, and release native datagrams
                // held for destinations with no session or lookup.
                // Cheap: it walks only the pending flow map, which the
                // backlog bounds, and the held-datagram map, which
                // `pending_max_destinations` bounds.
                ordered!(Mark::Step("NativeExpire"), self.native_expire());
                let (session_now, peering_now) = ordered!(
                    Mark::Step("Clocks"),
                    (Self::session_now(), Self::peering_now())
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::ReloadPeerAcl,
                    self.reload_peer_acl().await
                );
                // The host map hot-reloads on the same tick as the ACL. It
                // is polled separately from `reload_peer_acl` because the
                // ACL's embedded alias reloader and this snapshot are
                // distinct resources; the `path_mtu_lookup` cache and the
                // Nostr rendezvous subsystem are deliberately excluded
                // from `Reloadable` since neither reloads from a backing
                // file (see `node::reloadable`). The `path_mtu_lookup`
                // cache is nevertheless swept on this tick, by
                // `purge_expired_path_mtu` below: that is expiry, not
                // reload.
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::ReloadHostMap,
                    self.reload_host_map().await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::PollPendingConnects,
                    self.poll_pending_connects().await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::PollNostrRendezvous,
                    self.poll_nostr_rendezvous().await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::PollLanRendezvous,
                    self.poll_lan_rendezvous().await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::DrivePeerTimers,
                    self.drive_peer_timers(Self::interval_ms()).await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::PollSessionRekeys,
                    self.poll_session_rekeys(session_now).await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::PurgeIdleSessions,
                    self.purge_idle_sessions(session_now)
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::PurgeExpiredPathMtu,
                    self.purge_expired_path_mtu(Self::route_now())
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::ProcessPendingRetries,
                    self.process_pending_retries(peering_now).await
                );
                if node_fault!(TickFiltersFirst) {
                    instr_step!(
                        instr_on,
                        crate::instr::Domain::Tick,
                        crate::instr::Step::CheckBloomState,
                        self.check_bloom_state().await
                    );
                }
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::CheckTreeState,
                    self.check_tree_state().await
                );
                if !node_fault!(TickFiltersFirst) {
                    instr_step!(
                        instr_on,
                        crate::instr::Domain::Tick,
                        crate::instr::Step::CheckBloomState,
                        self.check_bloom_state().await
                    );
                }
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::ComputeMeshSize,
                    self.compute_mesh_size()
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::RecordStatsHistory,
                    self.record_stats_history()
                );
                // Catches any change to the node's egress limit that
                // no transport-change site saw, within one tick.
                ordered!(Mark::Step("PublishMtu"), self.publish_mtu());
                ordered!(Mark::Step("SweepIdentities"), self.sweep_identities());
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::CheckMmpReports,
                    self.check_mmp_reports().await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::CheckSessionMmpReports,
                    self.check_session_mmp_reports().await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::CheckLinkHeartbeats,
                    self.check_link_heartbeats().await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::PollLinkRekeys,
                    self.poll_link_rekeys().await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::CheckPendingLookups,
                    self.check_pending_lookups(Self::route_now()).await
                );
                // After CheckPendingLookups so a probe's resolve stage
                // observes this tick's lookup progress rather than the
                // previous tick's.
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::PollProbes,
                    self.poll_probes().await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::PollTransportDiscovery,
                    self.poll_transport_discovery().await
                );
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::SampleTransportCongestion,
                    self.sample_transport_congestion()
                );
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::ActivateConnectedUdpSessions,
                    self.activate_connected_udp_sessions().await
                );
                // Crypto worker threads that exited since the last tick.
                #[cfg(unix)]
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::PollWorkerLiveness,
                    self.poll_worker_liveness()
                );
                // Debug-build sweep of the peer-lifecycle map invariant
                // (leaked machines / machine-less legs); two map scans,
                // compiled out of release builds.
                #[cfg(debug_assertions)]
                instr_step!(
                    instr_on,
                    crate::instr::Domain::Tick,
                    crate::instr::Step::DebugAssertPeerMapsCoherent,
                    self.debug_assert_peer_maps_coherent()
                );
            }
        );
    }

    /// Process a single received packet.
    ///
    /// Dispatches based on the phase field in the 4-byte common prefix.
    ///
    /// Visible to the rest of `crate::node` so tests can drive a single
    /// packet through the dispatch, the same reach `handle_msg1` and
    /// `handle_msg2` already have.
    pub(in crate::node) async fn process_packet(&mut self, packet: ReceivedPacket) {
        #[cfg(all(test, unix))]
        crate::node::tests::link_bench::added_clones(&self.context);

        if packet.data.len() < COMMON_PREFIX_SIZE {
            return; // Drop packets too short for common prefix
        }

        let prefix = match CommonPrefix::parse(&packet.data) {
            Some(p) => p,
            None => return, // Malformed prefix
        };

        if prefix.version != FMP_VERSION {
            // The sender is unauthenticated. Whether this datagram may set
            // the protocol-mismatch cooldown rests only on its source being
            // the address the traversal reached and on no link to that peer
            // having been seen; that is all the evidence there is.
            let source = packet
                .remote_addr
                .as_str()
                .and_then(|text| text.parse::<SocketAddr>().ok());
            let peers = &self.peers;
            let evidence =
                self.runtime
                    .transports
                    .adopted()
                    .evidence(&packet.transport_id, source, |addr| {
                        peers.contains_key(addr)
                    });
            // The sender is not authenticated, so the line is limited by one
            // node-wide budget rather than per source.
            if tracing::enabled!(tracing::Level::DEBUG)
                && let Some(suppressed) = self.version_budget.admit(Instant::now())
            {
                debug!(
                    version = prefix.version,
                    transport_id = %packet.transport_id,
                    remote_addr = %packet.remote_addr,
                    head = %diag::head(&packet.data),
                    evidence = %evidence.label(),
                    suppressed,
                    "Unknown FMP version, dropping"
                );
            }

            // From the traversed peer's address before any link: the
            // discovery sweep would otherwise re-traverse a peer no msg1/msg2
            // exchange can succeed with. Bump the discovery-layer cooldown to
            // the long protocol-mismatch window and emit a single WARN per
            // fresh observation.
            if let MismatchEvidence::Traversed(npub) = evidence
                && let Some(handle) = self.nostr_rendezvous_handle()
            {
                handle.note_version_mismatch(
                    npub,
                    packet.transport_id,
                    &packet.remote_addr,
                    prefix.version,
                    FMP_VERSION,
                );
            }
            return;
        }

        // Drop a frame whose declared payload length disagrees with the
        // frame that arrived, before that field can be used as a parsing
        // input.
        //
        // Every transport's packets converge here, but the two families
        // reach this line differently. TCP, Tor and Nym read their frame
        // boundary out of this same field, so for them the comparison holds
        // by construction and never fires. UDP, Ethernet and BLE deliver one
        // whole frame per packet, where the arrived length is known exactly
        // and nothing compares the two today. A short read on those
        // transports is a truncated frame, which fails the AEAD tag or the
        // exact-size handshake parse already; this changes which reason it
        // is dropped for, not whether it is dropped.
        //
        // A `None` means the phase carries no fixed relationship and the
        // frame is left alone rather than rejected, so an unrecognised phase
        // still reaches the dispatch below and is handled there.
        if let Some(expected) = expected_payload_len(prefix.phase, packet.data.len())
            && prefix.payload_len != expected
        {
            if tracing::enabled!(tracing::Level::DEBUG)
                && let Some(suppressed) = self.length_budget.admit(Instant::now())
            {
                debug!(
                    phase = prefix.phase,
                    declared = prefix.payload_len,
                    expected,
                    len = packet.data.len(),
                    transport_id = %packet.transport_id,
                    remote_addr = %packet.remote_addr,
                    head = %diag::head(&packet.data),
                    suppressed,
                    "FMP payload_len disagrees with frame length, dropping"
                );
            }
            self.stats_mut()
                .record_reject(RejectReason::Transport(TransportReject::PayloadLenMismatch));
            return;
        }

        match prefix.phase {
            PHASE_ESTABLISHED => {
                self.handle_encrypted_frame(packet).await;
            }
            PHASE_MSG1 => {
                self.handle_msg1(packet).await;
            }
            PHASE_MSG2 => {
                self.handle_msg2(packet).await;
            }
            _ => {
                if tracing::enabled!(tracing::Level::DEBUG)
                    && let Some(suppressed) = self.handshake_budget.admit(Instant::now())
                {
                    debug!(
                        phase = prefix.phase,
                        transport_id = %packet.transport_id,
                        suppressed,
                        "Unknown FMP phase, dropping"
                    );
                }
            }
        }
    }
}

impl Node {
    /// Run the IPv6 adapter's host half for one packet an embedder that
    /// owns the TUN sent, and handle the datagram it produces.
    async fn handle_app(&mut self, packet: &[u8]) {
        if let Some(datagram) = self.runtime.adapter.ipv6tun_mut().outbound(packet) {
            self.handle_datagram(datagram).await;
        }
    }

    /// Register every key the DNS responder reported that is still waiting,
    /// so a packet the host sent after the answer finds it.
    ///
    /// The responder reports the key before it answers, so by the time the
    /// host's first packet to the name is read, the report is here.
    fn register_waiting(&mut self, rx: &mut crate::ipv6tun::link::LearnedRx) {
        while let Ok(report) = rx.try_recv() {
            self.register_learned(report);
        }
    }

    /// Register a key the adapter's DNS responder handed to the host, with
    /// the even-parity lift its npub names, and note the report handled.
    ///
    /// The responder reports only keys parsed from a resolved npub, so the
    /// key always converts today. One that did not would name no node: it is
    /// not registered, and the report is still noted handled so the count
    /// the adapter's forgets carry keeps moving.
    pub(in crate::node) fn register_learned(&mut self, report: crate::ipv6tun::link::Learned) {
        if let Ok(key) = report.peer.to_xonly() {
            let node_addr = fips_core::identity::NodeAddr::from_pubkey(&key);
            debug!(
                node_addr = %node_addr,
                "Registering identity from DNS resolution"
            );
            self.register_identity(node_addr, key.public_key(secp256k1::Parity::Even));
        }
        self.identity_cache.handled(report.seq);
    }
}

/// Compile-time check that the rx loop's future is `Send`, so an embedder can
/// spawn it on a multi-thread runtime. Handlers hold `&dyn Facts` across an
/// await, which keeps the future `Send` only while `Facts: Sync`. Built
/// outside `cfg(test)` only, where `Node` holds test state that is not `Sync`.
#[cfg(not(test))]
#[allow(dead_code)]
fn _assert_rx_loop_is_send(node: &mut Node) {
    fn require_send<T: Send>(_: T) {}
    require_send(node.run_rx_loop());
}
