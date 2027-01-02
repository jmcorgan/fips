//! The executors of the link and end-to-end session rekey machines.
//!
//! Each link's rekey machine decides its link's rekeys: it is polled on the
//! tick, starts and resends this node's rekeys, answers the peer's msg1,
//! completes on its msg2, cuts over and ends the drain, and the outputs it
//! returns there or from a msg1, msg2 or frame are carried out here.
//!
//! Each session's rekey machine runs its first handshake and decides its own
//! rekeys: it is polled on the tick here. `Sessions` (`crate::node::session`)
//! makes effects of its outputs, and what they log is worded here.

use crate::identity::OsEntropy;
use crate::node::diag::{self, OrNone};
#[cfg(test)]
use crate::node::order::{Act, Inner};
use crate::node::session::effect::RekeyNote;
use crate::node::session::{SessionEvent, SessionInstant};
use crate::node::settle::exec::Run;
use crate::node::settle::table::{Cell, Row, Transition, cell};
use crate::node::unsent::Unsent;
use crate::node::{Node, NodeError, TICK};
use crate::peer::{LinkOutput, LinkOutputs, LinkProfile, PeerClock, UdpSlot, peer_now};
use crate::proto::settle::input::Input as In;
use crate::proto::settle::join::{Event, Step, join};
use crate::proto::settle::output::{Denial, Output as Decided};
use crate::transport::tcp::INBOUND_IDLE_TIMEOUT;
use fips_core::identity::NodeAddr;
use fips_core::proto::rekey::{
    Abandon, Config, DEPLOYED_SESSION_FLOOR, EpochTag, FrameHint, Framed, Input, MAX_AFTER,
    MsgKind, Params, Purpose, Reason, RecordStore, RecvCopy, Role, Route, Slot, Teardown,
    msg1_span,
};
use fips_core::utils::index::SessionIndex;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tracing::{debug, info, trace, warn};

/// The span of a link rekey's msg1 resend ladder, in milliseconds: the
/// offset of its last configured rung (31 s at the default five resends),
/// whether or not the rung falls inside the attempt's budget. A link rekey
/// is given up at the smaller of this span plus one tick and the handshake
/// timeout, so the span plus two ticks bounds how long one is in flight.
/// The handshake resend interval and backoff do not shape it.
fn ladder_ms(rate_limit: &crate::config::RateLimitConfig) -> u64 {
    let resends = u8::try_from(rate_limit.handshake_max_resends).unwrap_or(u8::MAX);
    u64::try_from(msg1_span(resends).as_millis()).unwrap_or(u64::MAX)
}

/// The longest silence, in milliseconds, the node tolerates on a link it
/// keeps.
///
/// A link rekey's msg1 resend ladder, three ticks of scheduling slack, and
/// the longer of one heartbeat interval and the link-dead timeout. The
/// link-dead reap is suppressed while this node's own rekey is in flight,
/// which the ladder term and two of the ticks cover. 64 s at stock
/// settings.
pub(in crate::node) fn link_silence_ms(node: &crate::config::NodeConfig) -> u64 {
    let after_ms = node
        .heartbeat_interval_secs
        .max(node.link_dead_timeout_secs)
        .saturating_mul(1000);
    ladder_ms(&node.rate_limit)
        .saturating_add(u64::try_from(TICK.saturating_mul(3).as_millis()).unwrap_or(u64::MAX))
        .saturating_add(after_ms)
}

/// The inbound idle deadline for stream transports: how long an accepted
/// connection may go without delivering a complete frame once it has
/// delivered one.
///
/// At least `link_silence_ms`, so a connection carrying a link the node would
/// keep is never dropped by it, whatever the heartbeat, link-dead and resend
/// settings are; a connection carrying no live link is reclaimed. Fewer
/// handshake resends shorten that bound, but not this deadline below
/// [`INBOUND_IDLE_TIMEOUT`], which is the least a peer may be given
/// (FRC-1301).
pub(in crate::node) fn inbound_idle_timeout(
    node: &crate::config::NodeConfig,
) -> std::time::Duration {
    std::time::Duration::from_millis(link_silence_ms(node)).max(INBOUND_IDLE_TIMEOUT)
}

/// The most seconds a link rekey attempt's handshake term may run, whatever
/// `node.rate_limit.handshake_timeout_secs` says: a peer holding a pending
/// rekey assumes an unanswered attempt is given up within one check of this
/// (FRC-1201).
pub(crate) const REKEY_HANDSHAKE: u64 = 30;

/// The parameters each link's rekey machine is built with, from the node's
/// configuration.
///
/// The rekey thresholds (`node.rekey.after_secs` and `after_messages`)
/// start the machine's own rekeys, none before the link is one tick past
/// the 30 s link age at which a peer answers a msg1 as a rekey and the
/// session one tick past the 30 s after its last cutover below which a
/// 0.5.0 to 0.5.2 peer does not; the resend count
/// (`node.rate_limit.handshake_max_resends`) sets the rungs its msg1 may be
/// resent at, 1, 3, 7, 15 and 31 s at the defaults, of which only those
/// before the attempt's end are sent: the attempt ends at the smaller of
/// one tick after the last rung and the handshake timeout capped at
/// [`REKEY_HANDSHAKE`], 30 s at the defaults, and the next waits a
/// back-off; the tick and the capped handshake timeout bound every timer;
/// the pending hold outlasts the drain ceiling, a peer's retry after a lost
/// answer and the link-silence bound ([`Config::with_hold`]), and is the
/// one value computed from the uncapped timeout. The resend interval and backoff do not shape a
/// link rekey's msg1 ladder. A time trigger below the jitter plus the 30 s
/// link age at which a peer answers a msg1 as a rekey is raised to that
/// sum, and timers the machine refuses fall back to the link defaults,
/// each with a warning once. With `node.path.enabled` a msg1 that arrived
/// on the established link, on any of its proven paths, is answered on the
/// path it arrived on (FRC-1203); with multipath disabled every answer goes
/// on the established link with its fallback.
pub(crate) fn link_params(node: &crate::config::NodeConfig) -> Params {
    static TIMERS_WARNED: AtomicBool = AtomicBool::new(false);
    static AFTER_WARNED: AtomicBool = AtomicBool::new(false);
    // With multipath enabled a rekey answer goes on the path its msg1
    // arrived on (FRC-1203); set on the base so the fallbacks below keep
    // it.
    let base = Config {
        arrival: node.path.enabled,
        ..Config::fmp()
    };
    let configured = Config {
        handshake: Duration::from_secs(node.rate_limit.handshake_timeout_secs),
        check: TICK,
        resends: u8::try_from(node.rate_limit.handshake_max_resends).unwrap_or(u8::MAX),
        ..base
    }
    .with_hold(Duration::from_millis(link_silence_ms(node)));
    // The hold is computed from the configured timeout before the cap: a
    // peer's retry after a lost answer can run to its own configured
    // timeout, which a peer on an older release does not cap, and holding
    // longer is always allowed.
    let configured = Config {
        handshake: configured
            .handshake
            .min(Duration::from_secs(REKEY_HANDSHAKE)),
        ..configured
    };
    let timers = match Params::new(configured) {
        Ok(_) => configured,
        Err(e) => {
            if !TIMERS_WARNED.swap(true, Ordering::Relaxed) {
                warn!(
                    error = %e,
                    handshake_timeout_secs = node.rate_limit.handshake_timeout_secs,
                    "Link rekey timers use the defaults: the configured handshake timeout does not fit the 1 s tick"
                );
            }
            base
        }
    };
    let floor = Duration::from_secs(u64::from(timers.jitter)).saturating_add(timers.link_age);
    let configured_after = Duration::from_secs(node.rekey.after_secs.min(MAX_AFTER));
    if configured_after < floor && !AFTER_WARNED.swap(true, Ordering::Relaxed) {
        warn!(
            after_secs = node.rekey.after_secs,
            used_secs = floor.as_secs(),
            "Link rekeys start no sooner than the jitter plus the 30 s link age at which a peer answers them"
        );
    }
    let triggered = Config {
        after: configured_after.max(floor),
        messages: node.rekey.after_messages.min(timers.soft),
        floor_link: timers.link_age.saturating_add(timers.check),
        floor_session: DEPLOYED_SESSION_FLOOR.saturating_add(timers.check),
        ..timers
    };
    // The configuration's validation refuses an interval at or below the
    // jitter and a message trigger of zero, so only a configuration built
    // without it reaches the fallback.
    Params::new(triggered).unwrap_or_else(|e| {
        warn!(error = %e, "Link rekeys use the default thresholds");
        Params::new(timers).expect("the link defaults are valid")
    })
}

/// The node's store of closed links' replay records, keeping twice as
/// many as the node may hold peers (twice the default peer cap when the
/// cap is off), so a peering re-formed with the same peer epoch while its
/// entry is kept recognises the msg1s the closed link saw.
pub(in crate::node) fn link_records(
    limits: &crate::config::LimitsConfig,
) -> RecordStore<crate::peer::PeerInstant> {
    let cap = match limits.max_peers {
        0 => crate::config::LimitsConfig::default().max_peers,
        n => n,
    };
    RecordStore::new(cap.saturating_mul(2))
}

/// What carrying out a link machine's outputs found, for the caller's own
/// counting and logging.
#[derive(Debug, Default)]
pub(in crate::node) struct LinkReport {
    /// The step bound a new pending session's index: the machine answered
    /// the peer's msg1, or completed this node's own rekey on its msg2.
    pub(in crate::node) pending: bool,
    /// The machine asked for the restart gates on the msg1 it was given.
    pub(in crate::node) replace: bool,
    /// The machine asked for the msg1 it was given to be answered as a
    /// redial, with the msg1's ephemeral, which it has not recorded.
    pub(in crate::node) redial: Option<fips_core::proto::rekey::Digest>,
    /// The msg2s the machine asked to send in answer to the msg1 it was
    /// given, in order, each with the route the machine chose for it, for
    /// the caller to send relative to where the msg1 arrived.
    pub(in crate::node) replies: Vec<(Vec<u8>, Route)>,
    /// The slot a frame authenticated under and where its plaintext is.
    pub(in crate::node) delivered: Option<(Slot, Range<usize>)>,
    /// Why the input changed nothing (or only what its row names), in order.
    pub(in crate::node) rejects: Vec<Reason>,
    /// The peer was removed on the machine's teardown.
    pub(in crate::node) removed: bool,
}

impl Node {
    /// Poll every link's rekey machine now, and carry out what each asks
    /// for: its own rekey's start and msg1 resends and the abandon at the
    /// attempt deadline, the cutover to a pending session it completed, the
    /// drain's end, and the retirement of a pending session the peer never
    /// adopted. Each machine is polled on its own; the expiry pass inside
    /// one machine runs before its start pass, so its frees come before its
    /// allocations.
    pub(in crate::node) async fn poll_link_rekeys(&mut self) {
        self.rekeys_body().await;
        self.audit_live("poll_link_rekeys");
    }

    /// The work of [`Self::poll_link_rekeys`], which audits the per-peer maps
    /// after it.
    async fn rekeys_body(&mut self) {
        let addrs: Vec<NodeAddr> = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.has_session())
            .map(|(addr, _)| *addr)
            .collect();
        for addr in addrs {
            if let Some(out) = self.step_link(&addr, Input::Poll) {
                self.run_link_step(&addr, out).await;
            }
        }
    }

    /// Step `node_addr`'s link rekey machine with `input` now, lending it
    /// the node's index allocator and keys and the decrypt-worker fact.
    /// `None` when no such peer is held.
    pub(in crate::node) fn step_link(
        &mut self,
        node_addr: &NodeAddr,
        input: Input<'_, LinkProfile>,
    ) -> Option<LinkOutputs> {
        let workers = self.link_workers();
        let peer = self.peers.get_mut(node_addr)?;
        let out = peer.step_link(
            peer_now(),
            input,
            &mut self.index_allocator,
            &self.context.keys,
            workers,
            &mut self.open_buf,
        );
        self.sync_epoch(node_addr);
        Some(out)
    }

    /// Open the link frame `buf` under `node_addr`'s link rekey machine
    /// now, as [`Self::step_link`] steps it with `Input::Frame`: the same
    /// outputs, except that a frame under the current session in steady
    /// state comes back as `Framed::Delivered`, its delivery alone. `None`
    /// when no such peer is held.
    pub(in crate::node) fn link_frame(
        &mut self,
        node_addr: &NodeAddr,
        buf: &mut [u8],
        hint: FrameHint,
    ) -> Option<Framed<LinkProfile>> {
        let workers = self.link_workers();
        let peer = self.peers.get_mut(node_addr)?;
        let framed = peer.step_frame(
            peer_now(),
            buf,
            hint,
            &mut self.index_allocator,
            &self.context.keys,
            workers,
            &mut self.open_buf,
        );
        self.sync_epoch(node_addr);
        Some(framed)
    }

    /// Hold `node_addr` in the settlement core at the startup epoch its
    /// link rekey machine judges it by. A rekey that revealed the peer's
    /// restart takes its new epoch at the msg2, ahead of the cutover that
    /// reports the restart, so the core is told after every step.
    fn sync_epoch(&mut self, node_addr: &NodeAddr) {
        let epoch = self.peers.get(node_addr).and_then(|p| p.remote_epoch());
        if let Some(epoch) = epoch
            && self.core.held(node_addr).is_some_and(|h| h.epoch != epoch)
        {
            let _ = self.decide(In::PeerEpoch {
                peer: *node_addr,
                epoch,
            });
        }
    }

    /// Whether a decrypt-worker pool exists now, to which a link's new
    /// current session is offered at a cutover.
    pub(in crate::node) fn link_workers(&self) -> bool {
        #[cfg(unix)]
        return self.runtime.pools.decrypt().is_some();
        #[cfg(not(unix))]
        return false;
    }

    /// Carry out the outputs a step of `node_addr`'s link rekey machine
    /// returned, front to back, and report what the caller still has to
    /// act on: the msg2s answering a msg1, which go where the msg1 came
    /// from, a frame's delivery, the rejects, and a request for the restart
    /// gates. A send the transport refuses is loss: the machine is never
    /// told, and its deadlines bound what the loss costs.
    ///
    /// The outputs go through the settlement core's join, which says which
    /// of them are the core's: a restart report, a teardown and a
    /// replacement request. Until the node steps the core, each of those is
    /// acted on here. The join drops the teardown's reason, so it is read
    /// before the call for the teardown's log.
    pub(in crate::node) async fn run_link_step(
        &mut self,
        node_addr: &NodeAddr,
        out: LinkOutputs,
    ) -> LinkReport {
        let mut report = LinkReport::default();
        // An empty step (a worker's report of a frame in steady state, a
        // poll with nothing due) has nothing to join or carry out.
        if out.is_empty() {
            return report;
        }
        let started = out.iter().any(|o| {
            matches!(
                o,
                LinkOutput::Bind {
                    purpose: Purpose::Attempt,
                    ..
                }
            )
        });
        let ended = out.iter().find_map(|o| match o {
            LinkOutput::Teardown(why) => Some(*why),
            _ => None,
        });
        let Ok(steps) =
            join::<LinkProfile, PeerClock, OsEntropy, UdpSlot>(*node_addr, Event::Rekey { out })
        else {
            debug_assert!(false, "the join refused a rekey machine's step");
            return report;
        };
        let mut last_release = None;
        for step in steps {
            let output = match step {
                // Reported after the cutover's `Installed`, so the
                // announces the reset sends are sealed under the session
                // the restarted peer holds.
                Step::Core(In::Restarted { epoch, .. }) => {
                    // The settlement core asks the restart gates of a
                    // restart a rekey msg2 reveals, which they pass as the
                    // reply to this node's own rekey, and takes the epoch.
                    let peer = *node_addr;
                    for o in self.decide(In::Restarted { peer, epoch }) {
                        match o {
                            Decided::Reject {
                                why: Denial::Gate(refusal),
                                ..
                            } => {
                                debug!(
                                    peer = %self.peer_display_name(node_addr),
                                    reason = ?refusal,
                                    "Restart found during FMP rekey refused by the restart gates"
                                );
                            }
                            Decided::Reset { .. } if !node_fault!(RestartNotRouted) => {
                                self.reset_restarted(node_addr, epoch).await;
                            }
                            _ => {}
                        }
                    }
                    continue;
                }
                Step::Core(In::Ended { .. }) => {
                    if node_fault!(TeardownNotRouted) {
                        continue;
                    }
                    debug_assert!(ended.is_some(), "an end with no teardown");
                    if let Some(why) = ended {
                        warn!(
                            peer = %self.peer_display_name(node_addr),
                            reason = ?why,
                            "Link rekey machine ended the link"
                        );
                    }
                    let (removed, _, _) = self.decide_removal(In::Ended { peer: *node_addr });
                    if let Some(removed) = removed {
                        self.removed(node_addr, removed).await;
                    }
                    report.removed = true;
                    return report;
                }
                Step::Replace(_) => {
                    report.replace |= !node_fault!(ReplaceNotRouted);
                    continue;
                }
                Step::Redial { ephemeral, .. } => {
                    report.redial = Some(ephemeral);
                    continue;
                }
                Step::Core(input) => {
                    debug_assert!(false, "the join gave a rekey step {input:?}");
                    continue;
                }
                Step::Path(_) => {
                    debug_assert!(false, "the join gave a rekey step a path output");
                    continue;
                }
                Step::Rekey(output) => output,
            };
            match output {
                LinkOutput::Send { msg, kind, route } => match kind {
                    MsgKind::Msg1 => self.send_link_msg1(node_addr, &msg, started).await,
                    MsgKind::Msg2 => report.replies.push((msg, route)),
                    MsgKind::Setup | MsgKind::Ack | MsgKind::Msg3 => {
                        debug_assert!(false, "a link machine sent {kind:?}");
                    }
                },
                LinkOutput::Prompt { tag } => self.send_link_prompt(node_addr, tag).await,
                LinkOutput::Deliver { slot, range, .. } => report.delivered = Some((slot, range)),
                LinkOutput::Installed { role, .. } => self.link_cutover(node_addr, role),
                LinkOutput::Retired { .. } => {
                    if let Some(index) = last_release.take() {
                        trace!(
                            peer = %self.peer_display_name(node_addr),
                            index = %index,
                            "Rekey session retired, its index released"
                        );
                    }
                }
                LinkOutput::Reject(reason) => report.rejects.push(reason),
                LinkOutput::Abandoned(cause) => self.log_link_abandon(node_addr, cause),
                // The peer may have dropped the old peering, and what this
                // node announced with it, without this node noticing: a msg1
                // this node answered may be its redial, and a peer that no
                // longer held this node takes this node's own msg1 as a new
                // peer's. No record held here can show it, so the filter
                // goes again on the session the peer now holds, whichever
                // end began the rekey. The tree announce does too: settling
                // the record at the cutover marked it pending.
                LinkOutput::Rekeyed { role } => {
                    if cell(Row::FilterSend, &Transition::Cutover { role }) == Cell::Marked
                        && !node_fault!(CutoverSkipsFilterMark)
                    {
                        self.bloom_state.mark_update_needed(*node_addr);
                    }
                }
                LinkOutput::Reverted { .. } => {}
                LinkOutput::Bind { purpose, .. } => {
                    report.pending |= purpose == Purpose::Pending;
                    self.run_link_outputs(node_addr, vec![output]);
                }
                LinkOutput::Release(ref lease) => {
                    last_release = Some(SessionIndex::new(lease.index()));
                    self.run_link_outputs(node_addr, vec![output]);
                }
                LinkOutput::Unbind { .. }
                | LinkOutput::Delegate { .. }
                | LinkOutput::Revoke { .. } => {
                    self.run_link_outputs(node_addr, vec![output]);
                }
                // The core's, which the join never hands back as the
                // shell's.
                LinkOutput::PeerRestarted { .. }
                | LinkOutput::ReplaceRequested { .. }
                | LinkOutput::RedialRequested { .. }
                | LinkOutput::Teardown(_) => {
                    debug_assert!(false, "the join left a core output to the shell");
                }
            }
        }
        report
    }

    /// The link layer's routine for a peer restart its rekey revealed: the
    /// link is kept, on the session the restarted peer already holds, and
    /// everything held about the process that has gone is dropped. The
    /// end-to-end session with the peer is closed, with the clamp entry it
    /// tightened; the peer's tree declaration and filter are forgotten, so
    /// its announces, whose sequence numbers began again, are accepted; and
    /// this node's tree and filter are announced to it again, since it holds
    /// neither; and the operator's pin on the link ends, as it does when a
    /// restart or replacement builds a new link. The link's MMP was reset by
    /// the cutover that reported the restart, as at every cutover. These are
    /// the steps of the restart's plan, run in its order.
    async fn reset_restarted(&mut self, node_addr: &NodeAddr, epoch: [u8; 8]) {
        info!(
            peer = %self.peer_display_name(node_addr),
            epoch = %hex::encode(epoch),
            "Peer restart detected during FMP rekey, resetting what was held for its previous run"
        );
        let mut run = Run::new(*node_addr, Transition::Restarted);
        self.run(&mut run).await;
    }

    /// Close the end-to-end session with `addr` and what describes it: the
    /// path MTU learned for `addr`, which gives way to the link seed when
    /// `addr` is a direct peer. Returns whether a session was held.
    ///
    /// The IPv6 adapter's packets held for `addr` are left for the caller.
    /// A peer restart leaves them held: the peer is back, so the next
    /// session to it sends them, and the held-packet backstop answers them
    /// if nothing can reach it or they outlive the age bound.
    pub(in crate::node) fn close_session(&mut self, addr: &NodeAddr) -> bool {
        let ended = self.sessions.end(addr);
        let held = ended.is_some();
        if let Some(ended) = ended {
            self.session_gone(ended, None);
        }
        if !node_fault!(ClampEntryKept) {
            self.path_mtu_lookup_release(addr);
        }
        held
    }

    /// Send `node_addr`'s rekey msg1 on its link, without dialing: the first
    /// copy of an attempt when `first`, else a resend. A copy the transport
    /// refuses is lost, as one the network drops would be.
    async fn send_link_msg1(&mut self, node_addr: &NodeAddr, msg1: &[u8], first: bool) {
        let Some(peer) = self.peers.get(node_addr) else {
            return;
        };
        let (Some(transport_id), Some(remote_addr)) =
            (peer.transport_id(), peer.current_addr().cloned())
        else {
            return;
        };
        let link_id = peer.link_id();
        let Some(transport) = self.runtime.transports.get(&transport_id) else {
            return;
        };
        match self
            .send_nowait(transport, link_id, &remote_addr, msg1)
            .await
        {
            Ok(_) if first => debug!(
                peer = %self.peer_display_name(node_addr),
                "Rekey initiated, sent msg1 on existing link"
            ),
            Ok(_) => trace!(
                peer = %self.peer_display_name(node_addr),
                "Resent rekey msg1"
            ),
            Err(e) if e.is_transient() => debug!(
                peer = %self.peer_display_name(node_addr),
                error = %e,
                "Deferred rekey msg1: the transport is between interfaces"
            ),
            Err(e) => warn!(
                peer = %self.peer_display_name(node_addr),
                error = %e,
                first,
                "Failed to send rekey msg1"
            ),
        }
    }

    /// Seal the link prompt (a heartbeat) under `node_addr`'s session `tag`
    /// and send it on the link, without dialing. A prompt the machine
    /// refuses to seal, or the transport refuses to send, is logged and
    /// lost.
    async fn send_link_prompt(&mut self, node_addr: &NodeAddr, tag: EpochTag) {
        use crate::proto::fmp::wire::{FLAG_KEY_EPOCH, build_encrypted, build_established_header};
        let Some(peer) = self.peers.get_mut(node_addr) else {
            return;
        };
        let (Some(transport_id), Some(remote_addr)) =
            (peer.transport_id(), peer.current_addr().cloned())
        else {
            return;
        };
        let link_id = peer.link_id();
        let prompt = match peer.seal_prompt(peer_now(), tag) {
            Ok(p) => p,
            Err(e) => {
                debug!(
                    peer = %self.peer_display_name(node_addr),
                    refusal = ?e,
                    "Link rekey prompt not sealed"
                );
                return;
            }
        };
        let sealed = prompt.sealed;
        // A prompt that does not leave records its counter, so the peer's
        // report does not read it as path loss.
        let unsent = Unsent::Link {
            peer: *node_addr,
            tag: sealed.tag,
            counter: sealed.counter,
        };
        let theirs = SessionIndex::new(sealed.theirs.unwrap_or_default());
        let flags = if sealed.k { FLAG_KEY_EPOCH } else { 0 };
        let header =
            build_established_header(theirs, sealed.counter, flags, prompt.plaintext.len() as u16);
        let Ok(ciphertext) =
            fips_core::noise::seal(sealed.key.key(), sealed.counter, &header, &prompt.plaintext)
        else {
            self.runtime.unsent.push(unsent);
            return;
        };
        let wire = build_encrypted(&header, &ciphertext);
        let Some(transport) = self.runtime.transports.get(&transport_id) else {
            self.runtime.unsent.push(unsent);
            return;
        };
        if let Err(e) = self
            .send_nowait(transport, link_id, &remote_addr, &wire)
            .await
        {
            self.runtime.unsent.push(unsent);
            debug!(
                peer = %self.peer_display_name(node_addr),
                error = %e,
                "Failed to send link rekey prompt"
            );
        }
    }

    /// Run the shell's part of a cutover `node_addr`'s link machine made as
    /// `role`, and log it.
    fn link_cutover(&mut self, node_addr: &NodeAddr, role: Role) {
        let name = self.peer_display_name(node_addr);
        let Some(peer) = self.peers.get_mut(node_addr) else {
            return;
        };
        peer.after_cutover(role);
        let adopted = role == Role::Responder && peer.take_answered_off();
        let epoch = OrNone(peer.noise_session().map(diag::epoch_tag));
        let kbit_ours = peer.current_k_bit();
        if adopted {
            self.adopted(node_addr);
        }
        match role {
            Role::Initiator => debug!(
                peer = %name,
                epoch = %epoch,
                kbit_ours,
                "Rekey cutover complete (initiator), K-bit flipped"
            ),
            // The adopting frame's K-bit is the one the new session takes.
            Role::Responder => debug!(
                peer = %name,
                epoch = %epoch,
                kbit_frame = kbit_ours,
                kbit_ours,
                "Peer new-epoch frame authenticated, K-bit flip promoting new session"
            ),
        }
    }

    /// `node_addr` adopted a rekey answer that went out on the connection its
    /// msg1 arrived on, the link's own connection having gone: the core
    /// decides what the link is now, and the node's record of it follows.
    fn adopted(&mut self, node_addr: &NodeAddr) {
        for o in self.decide(In::Adopted { peer: *node_addr }) {
            match o {
                Decided::Turned { link, dir } => {
                    self.links.turned(link, dir);
                    debug!(
                        peer = %self.peer_display_name(node_addr),
                        dir = ?dir,
                        "Rekey answered on the msg1's connection adopted, link held as the peer's dial"
                    );
                }
                other => debug_assert!(false, "an adopted rekey answer gave {other:?}"),
            }
        }
    }

    /// Log an attempt or held session `node_addr`'s link machine gave up.
    fn log_link_abandon(&self, node_addr: &NodeAddr, cause: Abandon) {
        let peer = self.peer_display_name(node_addr);
        match cause {
            Abandon::Unanswered => debug!(
                peer = %peer,
                "FMP rekey aborted: msg1 unconfirmed after max retransmissions, abandoning cycle"
            ),
            Abandon::Yielded => debug!(
                peer = %peer,
                "Dual rekey initiation: we lose (larger addr), abandoning ours"
            ),
            Abandon::Unadopted => debug!(
                peer = %peer,
                "Rekey pending session retired: the initiator never adopted it"
            ),
            other => debug!(peer = %peer, cause = ?other, "Link rekey abandoned"),
        }
    }

    /// Carry out the outputs of `node_addr`'s link rekey machine that change
    /// the node's index maps and worker registrations, front to back: bind
    /// and unbind its indices in `peers_by_index`, offer receive halves to
    /// the decrypt workers and tell the machine which ones a worker accepted,
    /// revoke them, and free released indices. The map and the workers are
    /// keyed by the index alone: indices come from one allocator, so a frame
    /// naming a bound index finds its session whichever transport delivered
    /// it, and the transport each output records plays no part here. The one
    /// place a link's index maps and worker registrations change. The outputs
    /// of a `close`, a link's promotion and a cross-connection move are all
    /// of this kind.
    pub(in crate::node) fn run_link_outputs(&mut self, node_addr: &NodeAddr, out: LinkOutputs) {
        for output in out {
            match output {
                LinkOutput::Bind { index, .. } => {
                    act!(Act::Inner(Inner::Bound(index)));
                    self.peers_by_index.bind(index, *node_addr);
                }
                LinkOutput::Unbind { index, .. } => {
                    act!(Act::Inner(Inner::Unbound(index)));
                    if !node_fault!(UnbindKept) {
                        self.peers_by_index.unbind(&index);
                    }
                }
                LinkOutput::Delegate {
                    tag, index, recv, ..
                } => self.delegate_link_epoch(node_addr, tag, index, recv),
                LinkOutput::Revoke { index, .. } => {
                    act!(Act::Inner(Inner::Revoked(index)));
                    #[cfg(unix)]
                    self.unregister_decrypt_worker_session(index);
                    #[cfg(not(unix))]
                    let _ = index;
                }
                LinkOutput::Release(lease) => {
                    act!(Act::Inner(Inner::Freed(lease.index())));
                    let _ = self
                        .index_allocator
                        .free(SessionIndex::new(lease.release()));
                }
                // None of these comes from a close, a promotion or a move;
                // a step's are carried out by `run_link_step`.
                LinkOutput::Retired { .. }
                | LinkOutput::Installed { .. }
                | LinkOutput::Reverted { .. }
                | LinkOutput::Rekeyed { .. }
                | LinkOutput::PeerRestarted { .. }
                | LinkOutput::Reject(_)
                | LinkOutput::Abandoned(_)
                | LinkOutput::Teardown(_)
                | LinkOutput::Send { .. }
                | LinkOutput::Prompt { .. }
                | LinkOutput::Deliver { .. }
                | LinkOutput::ReplaceRequested { .. }
                | LinkOutput::RedialRequested { .. } => {}
            }
        }
    }

    /// Hand the receive half `recv` of `node_addr`'s session `tag` to a
    /// shard of the decrypt worker pool under `cache_key`, and step the
    /// peer's machine with the acceptance when the worker accepts it, before
    /// any other input reaches it. A `TrySendError::Full` on the per-worker
    /// channel leaves the session with the machine, so it is not
    /// black-holed, as does a session with no peer to hold its refusals. A
    /// no-op without a worker pool.
    #[cfg_attr(not(unix), allow(unused_variables))]
    fn delegate_link_epoch(
        &mut self,
        node_addr: &NodeAddr,
        tag: EpochTag,
        cache_key: u32,
        recv: RecvCopy,
    ) {
        #[cfg(unix)]
        {
            let Some(workers) = self.runtime.pools.decrypt().cloned() else {
                return;
            };
            let Some(fmp_cipher) = recv.key else {
                return;
            };
            let Some(replay_total) = self.peers.get(node_addr).map(|p| p.replay_total()) else {
                return;
            };
            let state = crate::node::decrypt_worker::OwnedSessionState {
                fmp_cipher,
                fmp_replay: recv.window,
                source_npub: None,
                replay_total,
            };
            if workers.register_session(cache_key, state) {
                self.decrypt_registered_sessions.insert(cache_key);
                let accepted = Input::Delegated { tag, only: () };
                for output in self.step_link(node_addr, accepted).unwrap_or_default() {
                    debug!(
                        peer = %self.peer_display_name(node_addr),
                        output = ?output,
                        "Link rekey machine refused a decrypt worker's acceptance"
                    );
                }
            }
        }
    }

    /// Poll every session's rekey machine at `now`, and carry out what each
    /// asks for: its first setup's resends and its retained msg3's, the
    /// end of an unanswered first attempt or of a session whose candidates
    /// all expired, its rekey msg3 resends with their probes, its keepalives
    /// and prompt repeats, and the cutover, revert and drain end it reports.
    pub(in crate::node) async fn poll_session_rekeys(&mut self, now: SessionInstant) {
        self.tell_sessions(SessionEvent::Polls { now }).await;
    }

    /// End the session to `dest`, whose machine closed it for `why`, with its
    /// first handshake still open when `opening`. Nothing will send what is
    /// held behind it, so each packet is answered with no route, as at a lookup
    /// that ends unanswered.
    pub(in crate::node) fn end_session(&mut self, dest: &NodeAddr, why: Teardown, opening: bool) {
        let name = self.peer_display_name(dest);
        self.close_session(dest);
        self.release_held_tun(dest);
        if opening {
            info!(dest = %name, ?why, "Session handshake timed out, removing");
        } else {
            info!(dest = %name, ?why, "FSP session closed by its rekey machine");
        }
    }

    /// Log what the rekey machine of the session to `dest` did. The wording is
    /// the one operators' log searches go by, and the rekey and interop suites
    /// count cutovers by it.
    pub(in crate::node) fn log_session_rekey(&self, dest: &NodeAddr, note: RekeyNote) {
        let peer = self.peer_display_name(dest);
        match note {
            RekeyNote::Moved {
                tag,
                role,
                evidence,
            } => match role {
                Role::Initiator => debug!(
                    %peer,
                    epoch = tag.get(),
                    ?evidence,
                    "FSP rekey cutover complete (initiator), new session keys current"
                ),
                Role::Responder => debug!(
                    %peer,
                    epoch = tag.get(),
                    ?evidence,
                    "FSP rekey cutover complete (responder), new session keys current"
                ),
            },
            RekeyNote::Retired(tag) => {
                trace!(%peer, epoch = tag.get(), "FSP session keys erased");
            }
            RekeyNote::Reverted(tag) => info!(
                %peer,
                epoch = tag.get(),
                "FSP peer heard under the previous keys after an assumed cutover, new keys back to waiting"
            ),
            RekeyNote::Abandoned { why, opening } => match (why, opening) {
                (Abandon::Unanswered, true) => debug!(
                    %peer,
                    "Session setup got no answer within the handshake timeout"
                ),
                (Abandon::Yielded, true) => debug!(
                    %peer,
                    "Simultaneous session initiation: our attempt gave way to the peer's completed one"
                ),
                (Abandon::Unanswered, false) => info!(
                    %peer,
                    "FSP rekey we initiated got no answer within the handshake timeout, session retained"
                ),
                (Abandon::Yielded, false) => debug!(
                    %peer,
                    "FSP rekey we initiated yielded to the peer's completed rekey"
                ),
                (why, _) => debug!(%peer, ?why, "FSP rekey given up"),
            },
            RekeyNote::CandidateExpired { opening: true } => debug!(
                %peer,
                "Session setup answered for the peer expired without msg3"
            ),
            RekeyNote::CandidateExpired { opening: false } => info!(
                %peer,
                "FSP rekey setup answered for the peer expired without msg3, session retained"
            ),
            // A forger reaches this once for each candidate, so it is no
            // warning.
            RekeyNote::AddrMismatch => debug!(
                src = %peer,
                reason = "addr-mismatch",
                "SessionMsg3 source address does not match the authenticated static key, dropping its candidate"
            ),
            RekeyNote::KeyMismatch => warn!(
                %peer,
                "FSP rekey: initiator static key differs from the established peer key"
            ),
            RekeyNote::Refused(reason) => {
                trace!(%peer, ?reason, "FSP rekey input changed nothing");
            }
            RekeyNote::PeerRestarted(epoch) => info!(
                %peer,
                epoch = %hex::encode(epoch),
                "FSP peer restarted, session rekeyed under its new startup epoch"
            ),
            RekeyNote::AckOfNothing => {
                debug!(%peer, "FSP SessionAck with no setup to answer, dropping");
            }
            RekeyNote::NotASessions(kind) => debug!(
                %peer,
                ?kind,
                "FSP session machine asked for a link handshake message, dropping"
            ),
            RekeyNote::PromptUnsealed(error) => {
                debug!(%peer, %error, "FSP rekey prompt not sealed");
            }
            RekeyNote::PromptUnplaced => debug!(
                %peer,
                "FSP rekey prompt has no destination coordinates, counted as lost"
            ),
        }
    }

    /// Log that the message `kind` of the handshake with `dest` was sent, or
    /// was not.
    pub(in crate::node) fn log_handshake_sent(
        &self,
        dest: &NodeAddr,
        kind: MsgKind,
        came: &Result<(), NodeError>,
    ) {
        let peer = self.peer_display_name(dest);
        match came {
            Ok(()) => trace!(%peer, ?kind, "Sent FSP handshake message"),
            Err(error) => debug!(
                %peer,
                ?kind,
                %error,
                "FSP handshake message not sent, counted as lost"
            ),
        }
    }

    /// Log that a prompt to `dest` was sent, or was not.
    pub(in crate::node) fn log_prompt_sent(&self, dest: &NodeAddr, came: &Result<(), NodeError>) {
        let peer = self.peer_display_name(dest);
        match came {
            Ok(()) => trace!(%peer, "Sent FSP rekey prompt"),
            Err(error) => debug!(%peer, %error, "FSP rekey prompt not sent, counted as lost"),
        }
    }
}
