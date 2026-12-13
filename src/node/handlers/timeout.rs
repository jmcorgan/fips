//! Timeout management for stale handshake connections, idle sessions,
//! and handshake message resend scheduling.

use crate::node::Node;
use crate::peer::machine::TimerKind;
use crate::proto::fmp::{
    ConnAction, ConnSnapshot, LifecycleView, PeerSnapshot, RekeyResendSnapshot,
};
use crate::proto::fsp::{FspAction, InitialMsg3ResendSnapshot};
use crate::transport::LinkId;
use tracing::{debug, info, warn};

impl LifecycleView for Node {
    fn stale_connections(&self, now_ms: u64, timeout_ms: u64) -> Vec<ConnSnapshot> {
        // `is_failed()` legs are always reaped here (~1s), as before. The
        // idle-timeout is reaped here ONLY for legs whose timeout is not already
        // driven by a machine `HandshakeTimeout` timer — i.e. inbound legs (IK
        // inbound arms none). Outbound legs with an armed timer are reaped by
        // `drive_handshake_timeouts`, so excluding them here avoids a double
        // reap.
        self.peer_machines
            .iter()
            .filter(|(_, machine)| machine.leg().is_some())
            .filter(|(link_id, machine)| {
                machine.is_failed()
                    || (machine.conn_is_timed_out(now_ms, timeout_ms)
                        && !self.peer_timers.get(*link_id).is_some_and(|timers| {
                            timers.contains_key(&TimerKind::HandshakeTimeout)
                        }))
            })
            .map(|(link_id, machine)| ConnSnapshot {
                link: *link_id,
                is_outbound: machine.conn_is_outbound(),
                retry_addr: machine.conn_expected_identity().map(|id| *id.node_addr()),
                resend_count: 0,
                msg1: Vec::new(),
            })
            .collect()
    }

    fn rekey_peers(&self) -> Vec<PeerSnapshot> {
        // The snapshot builder lives in `rekey` beside its drain/dampening
        // constants; the read-seam unifies here.
        self.rekey_peer_snapshots()
    }

    fn rekey_resend_candidates(&self, now_ms: u64) -> Vec<RekeyResendSnapshot> {
        self.rekey_resend_snapshots(now_ms)
    }
}

impl Node {
    /// Check for timed-out handshake connections and clean them up.
    ///
    /// Called periodically by the RX event loop. Removes connections that have
    /// been idle longer than the configured handshake timeout or are in Failed state.
    ///
    /// The stale/failed predicate and every registry mutation stay shell-side;
    /// the retry-then-teardown choreography is the pure
    /// [`Fmp::poll_timeouts`](crate::proto::fmp::Fmp::poll_timeouts) decision.
    pub(in crate::node) async fn check_timeouts(&mut self) {
        // First, and not behind the connection check below: a node with no
        // handshake in progress still holds TUN packets.
        self.release_stranded_tun_packets(std::time::Instant::now());
        // Not behind it either: a BLE channel that never carries a msg1
        // leaves no handshake connection to count.
        self.close_unproven_ble_links().await;

        if self.connection_count() == 0 {
            return;
        }

        let now_ms = Self::now_ms();
        let timeout_ms = self.config().node.rate_limit.handshake_timeout_secs * 1000;

        let stale = self.stale_connections(now_ms, timeout_ms);
        for action in self.fmp.poll_timeouts(stale) {
            match action {
                ConnAction::ScheduleRetry { peer, link } => {
                    self.note_leg_timeout(peer, link, now_ms)
                }
                ConnAction::Teardown { link } => {
                    // Log before cleanup (needs live connection state). The
                    // failure signal is now read from the control machine; the
                    // leg still carries direction/idle for the log fields.
                    let is_failed = self
                        .peer_machines
                        .get(&link)
                        .is_some_and(|machine| machine.is_failed());
                    if let Some(machine) = self
                        .peer_machines
                        .get(&link)
                        .filter(|machine| machine.leg().is_some())
                    {
                        let direction = machine.conn_direction();
                        if is_failed {
                            debug!(
                                link_id = %link,
                                direction = %direction,
                                "Failed handshake connection cleaned up"
                            );
                        } else {
                            debug!(
                                link_id = %link,
                                direction = %direction,
                                idle_secs =
                                    now_ms.saturating_sub(self.connection_last_activity(link)) / 1000,
                                "Stale handshake connection timed out"
                            );
                        }
                    }
                    self.cleanup_stale_connection(link, now_ms).await;
                }
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
    }

    /// Close each BLE channel that is unverified, has never completed a
    /// handshake, and has gone the handshake timeout since it was admitted
    /// or since this node last held a handshake or link on it, as FRC-1301
    /// Section 6.5.4 asks.
    ///
    /// A handshake leg's own reap, above, closes the channel it ran on; this
    /// covers a channel on which no leg was ever started, and one whose leg
    /// ended without a reap, a timeout after the node last held it.
    #[cfg(ble_available)]
    async fn close_unproven_ble_links(&mut self) {
        let timeout =
            std::time::Duration::from_secs(self.config().node.rate_limit.handshake_timeout_secs);
        for (tid, transport) in &self.transports {
            let crate::transport::TransportHandle::Ble(ble) = transport else {
                continue;
            };
            let held = |addr: &crate::transport::TransportAddr| {
                self.addr_to_link.contains_key(&(*tid, addr.clone()))
            };
            for addr in ble.close_unproven(timeout, held).await {
                debug!(
                    transport_id = %tid,
                    remote_addr = %addr,
                    "Closed a BLE channel that carried no handshake within the handshake timeout"
                );
            }
        }
    }

    /// Without BLE there is no channel to close.
    #[cfg(not(ble_available))]
    async fn close_unproven_ble_links(&mut self) {}

    /// Remove a handshake connection and all associated state.
    ///
    /// Frees the session index, removes pending_outbound entry, closes the
    /// underlying transport connection, and cleans up the link and address
    /// mapping. Does not log — callers provide context-appropriate log
    /// messages.
    pub(in crate::node) async fn cleanup_stale_connection(
        &mut self,
        link_id: LinkId,
        _now_ms: u64,
    ) {
        // Take the connection off its machine BEFORE disposing the machine
        // (the machine owns it), keeping it readable for the index/link
        // cleanup below. The machine shares the connection's `link_id` and
        // lifetime; dropping it here means a reaped handshake leg leaves no
        // dangling machine. A no-op for promoted peers — `promote_connection`
        // already consumed their connection, so this reaper never runs for
        // them.
        let _detached_leg = match self
            .peer_machines
            .get_mut(&link_id)
            .and_then(|machine| machine.take_leg())
        {
            Some(c) => c,
            None => return,
        };
        // Read the transport ID and session index off the surviving carrier
        // before disposing the machine (the leg no longer projects them).
        let (transport_id, our_index) = match self.peer_machines.get(&link_id) {
            Some(machine) => (machine.conn_transport_id(), machine.our_index()),
            None => (None, None),
        };
        self.remove_peer_machine(link_id);

        // Free session index and pending_outbound if allocated
        if let Some(idx) = our_index {
            if let Some(tid) = transport_id {
                self.pending_outbound.remove(&(tid, idx.as_u32()));
            }
            let _ = self.index_allocator.free(idx);
        }

        // Tear down the transport connection, not just the node-side state.
        // A connection-oriented transport otherwise keeps the socket, its
        // pool entry and its inbound-slot accounting alive after the node
        // has forgotten the handshake that socket belonged to, so a peer
        // that sends msg1 and then stalls holds an inbound slot forever.
        // Closing twice is harmless: every `close_connection` implementation
        // is `if let Some(conn) = pool.remove(addr)` and the connectionless
        // default is a no-op, so the handshake paths that already close and
        // then drop a link cannot be disturbed by this. A connection an active
        // peer also runs on (both legs of a BLE handshake share one) is left
        // open: it is that peer's, not the stale handshake's.
        self.close_handshake_link_connection(link_id).await;

        // Remove link and addr_to_link
        self.remove_link(&link_id);
        if let Some(transport_id) = transport_id {
            self.cleanup_bootstrap_transport_if_unused(transport_id);
        }
    }

    /// Act on the per-peer machine timers this tick.
    ///
    /// The sans-IO machine arms `SetTimer`/`CancelTimer` actions into
    /// [`peer_timers`](Node::peer_timers); this is the shell driver that acts on
    /// them: timeout reaps idle-timed-out outbound legs, retransmit resends the
    /// due msg1s. Handshake-TIMEOUT is driven before handshake-RETRANSMIT so a
    /// timed-out leg is reaped rather than resent on the same tick. The
    /// rekey/liveness kinds keep their own shell drivers, so only the two
    /// handshake kinds are driven here.
    pub(in crate::node) async fn drive_peer_timers(&mut self, now_ms: u64) {
        if self.peer_timers.is_empty() {
            return;
        }
        self.drive_handshake_timeouts(now_ms).await;
        self.drive_handshake_retransmits(now_ms).await;
    }

    /// Reap the outbound legs whose machine `HandshakeTimeout` timer marks them
    /// as machine-timeout-owned and which have idle-timed-out this tick.
    ///
    /// The timer's PRESENCE selects the leg (only OUTBOUND legs arm one — IK
    /// inbound arms none); the reap THRESHOLD is the shell `is_timed_out(now,
    /// config)` predicate, NOT the timer's stored deadline. This matters because
    /// the machine arms the timer from a hardcoded constant at dial, which is not
    /// authoritative for an operator-tuned `handshake_timeout_secs` — reading the
    /// threshold from config each tick keeps the reap neutral for any config, and
    /// off the `last_activity` clock exactly as the old `check_timeouts` did. A
    /// timed-out leg is reaped by the old Teardown path: the outbound retry
    /// reflex, then `cleanup_stale_connection` (which drops the machine + timers).
    ///
    /// `check_timeouts` keeps reaping everything else — `is_failed()` legs and the
    /// idle-timeout of legs without a machine timer (inbound legs).
    async fn drive_handshake_timeouts(&mut self, now_ms: u64) {
        let timeout_ms = self.config().node.rate_limit.handshake_timeout_secs * 1000;
        let timer_links: Vec<LinkId> = self
            .peer_timers
            .iter()
            .filter(|(_, timers)| timers.contains_key(&TimerKind::HandshakeTimeout))
            .map(|(link, _)| *link)
            .collect();
        for link in timer_links {
            // The idle-timeout threshold reads the survivor carrier's
            // last-activity; presence of a pending handshake is what decides
            // between reaping and dropping an orphan timer.
            let timed_out = self
                .peer_machines
                .get(&link)
                .is_some_and(|machine| machine.conn_is_timed_out(now_ms, timeout_ms));
            let (reap, retry_peer) = match self.has_pending_leg(&link) {
                true if timed_out => {
                    let retry_peer = if self
                        .peer_machines
                        .get(&link)
                        .is_some_and(|machine| machine.conn_is_outbound())
                    {
                        self.peer_machines
                            .get(&link)
                            .and_then(|machine| machine.conn_expected_identity())
                            .map(|id| *id.node_addr())
                    } else {
                        None
                    };
                    (true, retry_peer)
                }
                // Not yet idle-timed-out: leave the timer for a later tick.
                true => (false, None),
                false => {
                    // Orphan timer (connection already reaped elsewhere) — drop it.
                    if let Some(timers) = self.peer_timers.get_mut(&link) {
                        timers.remove(&TimerKind::HandshakeTimeout);
                    }
                    (false, None)
                }
            };
            if reap {
                if let Some(peer) = retry_peer {
                    self.note_leg_timeout(peer, link, now_ms);
                }
                debug!(link_id = %link, "Handshake connection timed out");
                self.cleanup_stale_connection(link, now_ms).await;
            }
        }
    }

    /// Fire due handshake-retransmit timers: resend the stored msg1.
    ///
    /// The pre-fold `resend_pending_handshakes` logic, re-homed: the *due* signal
    /// is the machine-armed timer (not the connection's `next_resend_at_ms`), and
    /// the resend counter lives on the machine (the operator-visible count reads
    /// from there). The wire bytes and transport target still come from the shell
    /// connection, the pure core computes the backoff schedule, and — matching the
    /// old shell exactly — the count and reschedule advance only on a successful
    /// send; a failed send neither advances the count nor marks the connection
    /// failed, it just retries next tick.
    async fn drive_handshake_retransmits(&mut self, now_ms: u64) {
        let max_resends = self.config().node.rate_limit.handshake_max_resends;
        let interval_ms = self.config().node.rate_limit.handshake_resend_interval_ms;
        let backoff = self.config().node.rate_limit.handshake_resend_backoff;

        // Collect due retransmit timers (kind-filtered).
        let due: Vec<LinkId> = self
            .peer_timers
            .iter()
            .filter(|(_, timers)| {
                timers
                    .get(&TimerKind::HandshakeRetransmit)
                    .is_some_and(|&at_ms| now_ms >= at_ms)
            })
            .map(|(link, _)| *link)
            .collect();
        if due.is_empty() {
            return;
        }

        // Classify each due link against the machine + connection. A timer whose
        // machine has left `SentMsg1` (promoted/gone) or has hit the resend cap
        // is dropped — no more resends, exactly as the old shell stopped
        // selecting a capped/settled connection; the handshake-timeout reaper
        // takes it from there.
        let mut candidates: Vec<ConnSnapshot> = Vec::new();
        let mut drop_timers: Vec<LinkId> = Vec::new();
        for link in due {
            let armed = match self.peer_machines.get(&link) {
                Some(machine)
                    if machine.is_handshaking_sent_msg1()
                        && machine.resend_count() < max_resends =>
                {
                    machine.resend_count()
                }
                Some(_) => {
                    drop_timers.push(link);
                    continue;
                }
                None => {
                    drop_timers.push(link);
                    continue;
                }
            };
            match self
                .peer_machines
                .get(&link)
                .and_then(|machine| machine.conn_handshake_msg1())
            {
                // Armed but the stored wire isn't there yet — leave the timer and
                // retry next tick (matches the old candidate filter skipping it).
                None => continue,
                Some(msg1) => candidates.push(ConnSnapshot {
                    link,
                    is_outbound: true,
                    retry_addr: None,
                    resend_count: armed,
                    msg1: msg1.to_vec(),
                }),
            }
        }
        for link in drop_timers {
            if let Some(timers) = self.peer_timers.get_mut(&link) {
                timers.remove(&TimerKind::HandshakeRetransmit);
            }
        }

        for action in self
            .fmp
            .poll_resends(candidates, now_ms, interval_ms, backoff)
        {
            let ConnAction::ResendMsg1 {
                link,
                bytes,
                next_resend_at_ms,
            } = action
            else {
                continue;
            };

            let (transport_id, remote_addr) = match self.peer_machines.get(&link) {
                Some(machine) if machine.leg().is_some() => {
                    match (machine.conn_transport_id(), machine.conn_source_addr()) {
                        (Some(tid), Some(addr)) => (tid, addr.clone()),
                        _ => continue,
                    }
                }
                _ => continue,
            };

            let sent = if let Some(transport) = self.transports.get(&transport_id) {
                match self
                    .send_nowait(transport, link, &remote_addr, &bytes)
                    .await
                {
                    Ok(_) => true,
                    Err(e) => {
                        debug!(
                            link_id = %link,
                            error = %e,
                            "Handshake msg1 resend failed"
                        );
                        false
                    }
                }
            } else {
                false
            };

            if sent {
                if let Some(machine) = self.peer_machines.get_mut(&link) {
                    machine.record_resend(next_resend_at_ms);
                    debug!(
                        link_id = %link,
                        resend = machine.resend_count(),
                        "Resent handshake msg1"
                    );
                }
                self.peer_timers
                    .entry(link)
                    .or_default()
                    .insert(TimerKind::HandshakeRetransmit, next_resend_at_ms);
            } else {
                // Failed send: keep retrying at the tick cadence (the old shell
                // left next_resend_at_ms unchanged so the connection stayed due).
                self.peer_timers
                    .entry(link)
                    .or_default()
                    .insert(TimerKind::HandshakeRetransmit, now_ms);
            }
        }
    }

    /// Resend session-layer handshake messages and timeout stale handshakes.
    ///
    /// For sessions still being set up:
    /// - Expire each responder candidate, and this node's initiator leg, once
    ///   it has exceeded the timeout window; remove the session when it holds
    ///   neither and any responder hold on it is a timeout window old.
    /// - If this node's own setup is due a resend and under max resends,
    ///   resend it wrapped in a fresh SessionDatagram (so routing can adapt).
    ///   Responder candidates are not resent on a timer.
    ///
    /// For an established initiator still holding its msg3, resend it until
    /// the peer is heard from or the budget is spent (see
    /// `resend_initial_msg3`). Established sessions are never removed here.
    pub(in crate::node) async fn resend_pending_session_handshakes(&mut self, now_ms: u64) {
        if self.sessions.is_empty() {
            return;
        }

        let timeout_ms = self.config().node.rate_limit.handshake_timeout_secs * 1000;
        let max_resends = self.config().node.rate_limit.handshake_max_resends;
        let interval_ms = self.config().node.rate_limit.handshake_resend_interval_ms;
        let backoff = self.config().node.rate_limit.handshake_resend_backoff;
        let ttl = self.config().node.session.default_ttl;

        // First pass: expire each handshake leg by its own age. Responder
        // candidates go one by one, from when their setup was admitted,
        // including those a tie-break loser keeps beside its session; this
        // node's initiator leg goes from its last activity. An entry goes
        // when it holds neither and its responder hold, if any, is a
        // handshake timeout old.
        for entry in self.sessions.values_mut() {
            entry.expire_candidates(now_ms, timeout_ms);
            if entry.is_established() {
                continue;
            }
            if entry.has_initiator_leg()
                && now_ms.saturating_sub(entry.last_activity()) > timeout_ms
                && (entry.has_candidates() || entry.responder_hold_open(now_ms, timeout_ms))
            {
                entry.drop_initiator_leg();
            }
        }
        let timed_out: Vec<crate::NodeAddr> = self
            .sessions
            .iter()
            .filter(|(_, entry)| {
                !entry.is_established()
                    && !entry.has_candidates()
                    && !entry.responder_hold_open(now_ms, timeout_ms)
                    && (!entry.has_initiator_leg()
                        || now_ms.saturating_sub(entry.last_activity()) > timeout_ms)
            })
            .map(|(addr, _)| *addr)
            .collect();

        for addr in &timed_out {
            let name = self.peer_display_name(addr);
            info!(dest = %name, "Session handshake timed out, removing");
            self.sessions.remove(addr);
            self.pending_tun_packets.remove(addr);
            self.path_mtu_lookup_release(addr);
        }

        // A paused initiator leg (this node lost a simultaneous-initiation
        // tie-break and is answering the peer's setup instead) is no live
        // attempt once the hold is the minimum age old with nothing
        // completed: the setup it yielded to may have been forged. Nor once
        // no candidate is left, since there is then nothing to answer
        // instead (a forger's msg3 drops its own candidate). Its resends
        // resume, due now.
        for entry in self.sessions.values_mut() {
            if entry.has_initiator_leg()
                && entry.initiator_paused()
                && (!entry.has_candidates() || entry.responder_hold_aged(now_ms))
            {
                entry.resume_initiator(now_ms);
            }
        }

        // Second pass: collect resend candidates. Only this node's own
        // setup is resent here: a responder candidate sends one ack per
        // setup it receives and no more, and the initiator's own setup
        // resend recovers a lost ack.
        let my_addr = *self.node_addr();
        let candidates: Vec<(crate::NodeAddr, Vec<u8>)> = self
            .sessions
            .iter()
            .filter(|(_, entry)| {
                !entry.is_established()
                    && entry.has_initiator_leg()
                    && !entry.initiator_paused()
                    && entry.handshake_payload().is_some()
                    && entry.resend_count() < max_resends
                    && entry.next_resend_at_ms() > 0
                    && now_ms >= entry.next_resend_at_ms()
            })
            .map(|(addr, entry)| (*addr, entry.handshake_payload().unwrap().to_vec()))
            .collect();

        for (dest_addr, payload) in candidates {
            use crate::proto::link::SessionDatagram;

            let mut datagram = SessionDatagram::new(my_addr, dest_addr, payload).with_ttl(ttl);
            let sent = match self.send_session_datagram(&mut datagram).await {
                Ok(_) => true,
                Err(e) => {
                    debug!(
                        dest = %self.peer_display_name(&dest_addr),
                        error = %e,
                        "Session handshake resend failed"
                    );
                    false
                }
            };

            if sent && let Some(entry) = self.sessions.get_mut(&dest_addr) {
                let count = entry.resend_count() + 1;
                let next = now_ms + (interval_ms as f64 * backoff.powi(count as i32)) as u64;
                entry.record_resend(next);
                debug!(
                    dest = %self.peer_display_name(&dest_addr),
                    resend = count,
                    "Resent session handshake"
                );
            }
        }

        self.resend_initial_msg3(now_ms).await;
    }

    /// Resend an established initiator's retained msg3 until the responder is
    /// heard from, and stop retaining it once the resend budget is spent.
    ///
    /// The initiator is established the moment msg3 leaves; the responder only
    /// once it arrives. The responder does not resend its SessionAck, and a
    /// second ack, drawn by a resent setup, is refused by an established
    /// entry, so a lost msg3 is repaired only here and by the established arm
    /// of `handle_session_setup`, which answers a setup from the waiting
    /// responder with this msg3. The payload is released by the first inbound frame that
    /// authenticates on the session (`handle_encrypted_session_msg`) or, here,
    /// when the budget is spent. Runs whether or not periodic rekey is enabled.
    async fn resend_initial_msg3(&mut self, now_ms: u64) {
        use crate::proto::link::SessionDatagram;

        let candidates = self.initial_msg3_resend_snapshots(now_ms);
        if candidates.is_empty() {
            return;
        }
        let max_resends = self.config().node.rate_limit.handshake_max_resends;
        let interval_ms = self.config().node.rate_limit.handshake_resend_interval_ms;
        let backoff = self.config().node.rate_limit.handshake_resend_backoff;
        let ttl = self.config().node.session.default_ttl;
        let my_addr = *self.node_addr();

        for action in self.fsp.poll_initial_msg3_resends(candidates, max_resends) {
            match action {
                FspAction::ReleaseInitialMsg3 { addr } => {
                    if let Some(entry) = self.sessions.get_mut(&addr) {
                        entry.clear_handshake_payload();
                    }
                    info!(
                        dest = %self.peer_display_name(&addr),
                        "Session msg3 unconfirmed after max resends, no longer resending"
                    );
                }
                FspAction::ResendInitialMsg3 { addr } => {
                    let payload = match self.sessions.get(&addr).and_then(|e| e.handshake_payload())
                    {
                        Some(p) => p.to_vec(),
                        None => continue,
                    };
                    let mut datagram = SessionDatagram::new(my_addr, addr, payload).with_ttl(ttl);
                    let sent = match self.send_session_datagram(&mut datagram).await {
                        Ok(_) => true,
                        Err(e) => {
                            debug!(
                                dest = %self.peer_display_name(&addr),
                                error = %e,
                                "Session msg3 resend failed"
                            );
                            false
                        }
                    };
                    if sent && let Some(entry) = self.sessions.get_mut(&addr) {
                        let count = entry.resend_count() + 1;
                        let next =
                            now_ms + (interval_ms as f64 * backoff.powi(count as i32)) as u64;
                        entry.record_resend(next);
                        debug!(
                            dest = %self.peer_display_name(&addr),
                            resend = count,
                            "Resent session msg3"
                        );
                    }
                }
                #[allow(unreachable_patterns)]
                _ => {}
            }
        }
    }

    /// Snapshot every established session still retaining its initial msg3,
    /// pre-evaluating the resend-due predicate against `now_ms` so the core
    /// reads no clock.
    ///
    /// `is_established()` partitions the shared handshake resend slot: a
    /// non-established entry's SessionSetup or SessionAck belongs to the passes
    /// above, an established entry's msg3 to this one.
    fn initial_msg3_resend_snapshots(&self, now_ms: u64) -> Vec<InitialMsg3ResendSnapshot> {
        self.sessions
            .iter()
            .filter(|(_, entry)| entry.is_established() && entry.handshake_payload().is_some())
            .map(|(addr, entry)| InitialMsg3ResendSnapshot {
                addr: *addr,
                resend_count: entry.resend_count(),
                resend_due: entry.next_resend_at_ms() != 0 && now_ms >= entry.next_resend_at_ms(),
            })
            .collect()
    }

    /// Release TUN packets held for a destination nothing is still working
    /// to deliver, or held for longer than any legitimate wait.
    ///
    /// A destination is live while it has a session entry in any state, a
    /// pending lookup, or some peer's filter reaching it (a filter that
    /// arrived inside the routing hold keeps the destination until its next
    /// retransmit starts a lookup). Inside the hold no destination is
    /// released for being not live; the age bound applies always. Each
    /// released packet is answered with ICMPv6 no-route.
    pub(in crate::node) fn release_stranded_tun_packets(&mut self, now: std::time::Instant) {
        let in_hold = self.routing_hold_active(now);

        // Queues written without a stamp still age out; stamps left behind by
        // a removal site that does not clear them are dropped.
        for dest in self.pending_tun_packets.keys() {
            self.pending_tun_since
                .entry(*dest)
                .or_insert_with(|| super::session::HeldStamp::new(now));
        }
        let held = &self.pending_tun_packets;
        self.pending_tun_since
            .retain(|dest, _| held.contains_key(dest));

        let max_age = self.pending_tun_max_age();
        let stranded: Vec<(crate::NodeAddr, &'static str)> = self
            .pending_tun_since
            .iter()
            .filter_map(|(dest, stamp)| {
                let live = self.sessions.contains_key(dest)
                    || self.lookup.pending_lookups.contains_key(dest)
                    || self.peers.values().any(|peer| peer.may_reach(dest));
                let age = now.saturating_duration_since(stamp.since);
                is_stranded(live, in_hold, age, max_age)
                    .then_some((*dest, if age > max_age { "max-age" } else { "not-live" }))
            })
            .collect();

        for (dest, reason) in stranded {
            let packets = self.release_held_tun(&dest);
            debug!(
                dest = %self.peer_display_name(&dest),
                packets,
                reason,
                "Released held TUN packets nothing is still working to deliver"
            );
        }

        let at_bound =
            self.pending_tun_packets.len() >= self.config().node.session.pending_max_destinations;
        if let Some(refused) = self.pending_tun_bound_log.tick(at_bound, now) {
            info!(
                refused,
                "Held-packet destination table below its bound again; packets to new destinations were refused while it was full"
            );
        }
    }

    /// The longest a destination's TUN packets stay held, counted from the
    /// destination's stamp (when it was first held, or the latest lookup or
    /// session started for it; see `HeldStamp`), not from when each packet
    /// was held: the whole lookup schedule plus the handshake timeout, the
    /// longest a legitimate destination waits for its lookup and then its
    /// session, with one tick of margin per lookup rung and one for the
    /// handshake sweep, since each deadline is noticed on a tick.
    pub(in crate::node) fn pending_tun_max_age(&self) -> std::time::Duration {
        let node = &self.config().node;
        let ladder = &node.lookup.attempt_timeouts_secs;
        let rungs = ladder.len() as u64;
        let secs = ladder
            .iter()
            .fold(0u64, |sum, s| sum.saturating_add(*s))
            .saturating_add(node.rate_limit.handshake_timeout_secs)
            .saturating_add(
                rungs
                    .saturating_add(1)
                    .saturating_mul(node.tick_interval_secs),
            );
        std::time::Duration::from_secs(secs)
    }

    /// Remove established sessions that have been idle too long.
    ///
    /// A session is idle from the later of its last application data
    /// (`last_activity`) and its last completed rekey (`rekeyed_ms`). The
    /// rekey counts because a peer that sets up a session again while this
    /// node still holds it is answered with a rekey, and removing that
    /// session on the old deadline would leave the peer holding it alone.
    ///
    /// Only targets sessions in the Established state. Entries still being set
    /// up, with an initiator leg or responder candidates, are handled by the
    /// handshake timeout.
    pub(in crate::node) fn purge_idle_sessions(&mut self, now_ms: u64) {
        let timeout_ms = self.config().node.session.idle_timeout_secs * 1000;
        if timeout_ms == 0 {
            return; // disabled
        }

        let idle: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, entry)| {
                let quiet_since = entry.last_activity().max(entry.rekeyed_ms());
                entry.is_established() && now_ms.saturating_sub(quiet_since) > timeout_ms
            })
            .map(|(addr, _)| *addr)
            .collect();

        for addr in idle {
            // Compute display name before removing the session
            let name = self.peer_display_name(&addr);

            // Log MMP teardown metrics before removing the session
            if let Some(entry) = self.sessions.get(&addr)
                && let Some(mmp) = entry.mmp()
            {
                Self::log_session_mmp_teardown(&name, mmp);
            }
            self.sessions.remove(&addr);
            self.pending_tun_packets.remove(&addr);
            self.path_mtu_lookup_release(&addr);
            debug!(
                dest = %name,
                idle_secs = timeout_ms / 1000,
                "Idle session removed (no application data)"
            );
        }
    }

    /// Expire `path_mtu_lookup` entries that nothing else will ever release.
    ///
    /// The callers of `path_mtu_lookup_release` all fire on session or peer
    /// state, so an entry written by the discovery `LookupResponse` carrier
    /// for a destination this node neither peers with nor opens a session
    /// with has no release path at all. Keep-tighter then makes one such
    /// response permanent: a `path_mtu` of 256 pins that destination's
    /// SYN-time MSS clamp at 119 bytes until the process restarts. Only those entries carry a
    /// `learned_ms`, and only they are expired here.
    ///
    /// The deadline is the coordinate cache's own TTL, because the same
    /// `LookupResponse` writes both stores: the clamp cannot outlive the
    /// route it was learned with, and shortening `node.cache.coord_ttl_secs`
    /// shortens this with it. A TTL of zero disables the pass, matching
    /// `purge_idle_sessions`.
    pub(in crate::node) fn purge_expired_path_mtu(&mut self, now_ms: u64) {
        use crate::upper::tun::PathMtuEntry;

        let ttl_ms = self.config().node.cache.coord_ttl_secs * 1000;
        if ttl_ms == 0 {
            return; // disabled
        }
        let stale = |e: &PathMtuEntry| {
            e.learned_ms
                .is_some_and(|at| now_ms.saturating_sub(at) >= ttl_ms)
        };

        // Read-scan first: an ordinary tick expires nothing, and the TUN
        // reader and writer take this lock on every packet.
        let expired: Vec<crate::FipsAddress> = match self.path_mtu_lookup.read() {
            Ok(map) => map
                .iter()
                .filter(|(_, e)| stale(e))
                .map(|(a, _)| *a)
                .collect(),
            Err(e) => {
                warn!(error = %e, "path_mtu_lookup read lock poisoned; expiry pass skipped");
                return;
            }
        };
        if expired.is_empty() {
            return;
        }

        match self.path_mtu_lookup.write() {
            Ok(mut map) => {
                for addr in &expired {
                    // Re-test under the write lock. The read guard was dropped
                    // before this one was taken, so a fresh value may have
                    // landed in between; without this the pass would delete a
                    // value that was just learned.
                    if map.get(addr).is_some_and(stale) {
                        map.remove(addr);
                    }
                }
            }
            Err(e) => {
                warn!(error = %e, "path_mtu_lookup write lock poisoned; entries not expired");
                return;
            }
        }

        // Restore what local configuration knows, the same way
        // `path_mtu_lookup_release` does. A tighter remote claim overwrites a
        // direct peer's link MTU under keep-tighter, so an expired entry may
        // be sitting on top of a seed, and a bare removal would drop that peer
        // to the conservative ceiling until its link re-handshakes.
        let gone: std::collections::HashSet<crate::FipsAddress> = expired.iter().copied().collect();
        let seeds: Vec<(
            crate::NodeAddr,
            crate::transport::TransportId,
            crate::transport::TransportAddr,
        )> = self
            .peers
            .iter()
            .filter(|(addr, _)| gone.contains(&crate::FipsAddress::from_node_addr(addr)))
            .filter_map(|(addr, p)| Some((*addr, p.transport_id()?, p.current_addr()?.clone())))
            .collect();
        for (addr, tid, taddr) in seeds {
            self.seed_path_mtu_for_link_peer(&addr, tid, &taddr);
        }

        debug!(
            expired = expired.len(),
            "Expired remote-learned path_mtu_lookup entries"
        );
    }
}

/// Whether a held TUN destination is released: nothing is working to deliver
/// it once routing has had time to converge, or it has waited past the age
/// bound whatever else is true.
fn is_stranded(
    live: bool,
    in_hold: bool,
    age: std::time::Duration,
    max_age: std::time::Duration,
) -> bool {
    (!live && !in_hold) || age > max_age
}

#[cfg(test)]
mod stranded_tests {
    use super::is_stranded;
    use std::time::Duration;

    #[test]
    fn is_stranded_releases_a_destination_with_no_session_lookup_or_filter_only_after_the_hold_or_past_its_age()
     {
        let max = Duration::from_secs(50);
        let young = Duration::ZERO;
        let at_max = max;
        let old = max + Duration::from_millis(1);
        // (live, in_hold, age, released)
        let table = [
            (false, false, young, true),
            (false, true, young, false),
            (true, false, young, false),
            (true, true, young, false),
            (false, true, at_max, false),
            (true, false, at_max, false),
            (true, true, old, true),
            (true, false, old, true),
            (false, true, old, true),
            (false, false, old, true),
        ];
        for (live, in_hold, age, want) in table {
            assert_eq!(
                is_stranded(live, in_hold, age, max),
                want,
                "live={live}, in_hold={in_hold}, age={age:?}"
            );
        }
    }
}
