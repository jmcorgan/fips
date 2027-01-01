//! Sans-IO MMP (metrics protocol) reporting decision core.
//!
//! Pure, runtime-agnostic report-fan-out / liveness / heartbeat decisions,
//! migrated out of the async node shell. The async I/O adapters in
//! `node::handlers::mmp` build the per-entity snapshots over live node state
//! (pre-computing every clock read into plain `bool` snapshot fields, and
//! resolving the rekey-suppression predicate shell-side), call the `plan_*`
//! decisions, and drive the returned [`MmpAction`]s — the actual sends,
//! registry mutations, `proto/mmp/` primitive calls, metrics, and logging. No
//! I/O, no clock, no metrics, no logging here.
//!
//! Unlike routing/discovery (whose cores do live cross-table reads through a
//! `RoutingView`), MMP's decisions are per-entity over data the shell's collect
//! loop already snapshots, so the read-seam is the **snapshot vector** (the
//! FMP-style injected-snapshot form), not a live trait.

use super::MmpMode;
use super::state::Mmp;
use crate::identity::NodeAddr;
use alloc::vec::Vec;

/// A snapshot of one active peer's liveness/heartbeat-relevant state, taken by
/// the shell so the core decides without touching live `Node` state or reading
/// a clock.
///
/// Every clock read is resolved shell-side into a plain `bool` before the
/// snapshot reaches the core: `time_dead` is the pre-evaluated dead-timeout
/// predicate (monotonic `Instant` delta since last receive or session start),
/// `heartbeat_due` is the pre-evaluated heartbeat-interval predicate, and
/// `rekey_active` is the pre-evaluated FMP rekey-suppression predicate. The
/// core applies only the reap-vs-heartbeat precedence with **no** clock read.
pub struct PeerLivenessSnapshot {
    /// The peer's node address (reap / heartbeat target).
    pub peer: NodeAddr,
    /// The peer has not sent a frame within the link dead timeout
    /// (`now - (last_recv | session_start) >= dead_timeout`).
    pub time_dead: bool,
    /// An FMP rekey handshake is genuinely in flight with retransmission budget
    /// left; suppresses teardown of an otherwise-silent rekey link.
    pub rekey_active: bool,
    /// A heartbeat is due. Two conditions, both resolved shell-side: elapsed
    /// since the last heartbeat that *landed* is >= the heartbeat interval (or
    /// none has), and — only when the last attempt failed — the failure-retry
    /// gap has passed since that attempt. The retry gap deliberately does not
    /// apply to a healthy peer, or it would floor the configured interval.
    pub heartbeat_due: bool,
}

/// A snapshot of one active peer's link-layer report-gating state, taken by the
/// shell so the core decides the report fan-out without touching live `Node`
/// state or reading a clock.
///
/// Every timing read is resolved shell-side into a plain `bool`: `sr_due` /
/// `rr_due` are the pre-evaluated `should_send_report` gates on the peer's
/// `proto/mmp/` sender/receiver primitives, and `log_due` is the pre-evaluated
/// `should_log` gate. `send_sr`/`send_rr` are the profile provide/want flags:
/// the IK handshake has no profile negotiation, so the shell sets them to the
/// constant `true` (ANDing a runtime `true` is a no-op).
pub struct LinkReportSnapshot {
    /// The peer's node address (report target).
    pub peer: NodeAddr,
    /// The peer's MMP reporting mode (gates which reports are eligible).
    pub mode: MmpMode,
    /// The peer's profile provides/wants a SenderReport. Constant `true`, since
    /// the IK handshake has no profile negotiation.
    pub send_sr: bool,
    /// The peer's profile provides/wants a ReceiverReport. See `send_sr`.
    pub send_rr: bool,
    /// A SenderReport is due (`mmp.sender.should_send_report(now)`).
    pub sr_due: bool,
    /// A ReceiverReport is due (`mmp.receiver.should_send_report(now)`).
    pub rr_due: bool,
    /// A periodic operator log is due (`mmp.should_log(now)`).
    pub log_due: bool,
}

/// Which link-layer report the shell should build/encode/send for a
/// [`SendLinkReport`](MmpAction::SendLinkReport) action.
pub enum LinkReportKind {
    /// A SenderReport (Full mode only): `mmp.sender.build_report(now)`.
    Sender,
    /// A ReceiverReport (Full and Lightweight modes):
    /// `mmp.receiver.build_report(now)`.
    Receiver,
}

/// A registry/transport effect the async shell performs on the core's behalf.
///
/// The heartbeat/liveness decision emits [`ReapPeer`]/[`Heartbeat`]; the
/// link-report fan-out emits [`SendLinkReport`]/[`LogLink`].
///
/// [`ReapPeer`]: MmpAction::ReapPeer
/// [`Heartbeat`]: MmpAction::Heartbeat
/// [`SendLinkReport`]: MmpAction::SendLinkReport
/// [`LogLink`]: MmpAction::LogLink
pub enum MmpAction {
    /// Reap a dead peer: the shell runs `remove_active_peer` +
    /// `schedule_reconnect` (with its wall-clock `now_ms`).
    ReapPeer { peer: NodeAddr },
    /// Send a heartbeat to `peer`: the shell runs `mark_heartbeat_attempt`,
    /// then the encrypted link send, and `mark_heartbeat_sent` **only if that
    /// send returned cleanly**.
    ///
    /// The order and the condition are the contract, not an implementation
    /// detail. Stamping the success before the send makes a failed heartbeat
    /// indistinguishable from a delivered one, which suppresses the next
    /// attempt for a full interval even though the peer heard nothing; the
    /// separate attempt stamp is what spaces the retries without doing that.
    Heartbeat { peer: NodeAddr },
    /// Build (shell: `proto/mmp/` `build_report` + `encode`) and send the given
    /// link report over the encrypted link. The interval-advancing
    /// `build_report` mutation happens **only** while driving this action, so an
    /// ungated report never advances its interval.
    SendLinkReport {
        peer: NodeAddr,
        kind: LinkReportKind,
    },
    /// Emit the periodic link operator log for `peer` (shell owns the `tracing`
    /// call and runs `mark_logged`).
    LogLink { peer: NodeAddr },
}

impl Mmp {
    /// Decide the per-tick reap/heartbeat choreography for the peers the shell
    /// snapshotted. Reproduces the pre-refactor `check_link_heartbeats` logic
    /// exactly:
    ///
    /// - A peer past the dead timeout with no rekey in flight
    ///   (`time_dead && !rekey_active`) is reaped and considered for nothing
    ///   else — it is **not** also sent a heartbeat (the pre-refactor
    ///   `continue`, plus the "skip just-reaped peers" guard).
    /// - Otherwise, a peer whose heartbeat is due gets a heartbeat.
    ///
    /// Actions are returned phase-grouped (all reaps, then all heartbeats) to
    /// preserve the pre-refactor two-loop global execution order (every dead
    /// peer removed + reconnect-scheduled before any heartbeat is sent). Pure
    /// over the snapshots.
    pub fn plan_heartbeats(&self, peers: &[PeerLivenessSnapshot]) -> Vec<MmpAction> {
        let mut reaps = Vec::new();
        let mut heartbeats = Vec::new();
        for snap in peers {
            if snap.time_dead && !snap.rekey_active {
                reaps.push(MmpAction::ReapPeer { peer: snap.peer });
                continue;
            }
            if snap.heartbeat_due {
                heartbeats.push(MmpAction::Heartbeat { peer: snap.peer });
            }
        }
        reaps.extend(heartbeats);
        reaps
    }

    /// Decide the per-tick link-layer report fan-out for the peers the shell
    /// snapshotted. Reproduces the pre-refactor `check_mmp_reports` gating
    /// exactly:
    ///
    /// - A SenderReport is emitted for a `Full`-mode peer whose profile provides
    ///   it and whose sender interval is due (`mode == Full && send_sr &&
    ///   sr_due`).
    /// - A ReceiverReport is emitted for any non-`Minimal`-mode peer whose
    ///   profile provides it and whose receiver interval is due (`mode !=
    ///   Minimal && send_rr && rr_due`).
    /// - A `LogLink` marker is emitted for any peer whose operator-log interval
    ///   is due (`log_due`).
    ///
    /// Actions are returned phase-grouped — all SenderReport sends (in peer
    /// order), then all ReceiverReport sends (in peer order), then all log
    /// markers — to preserve the pre-refactor collect-then-send order (every
    /// SenderReport sent before any ReceiverReport). Logs come last: the shell
    /// runs `build_report` while driving the send actions, so a peer's log
    /// (which reads that peer's post-build cumulative counters, unaffected by any
    /// other peer's build) reads the same state it did when the original emitted
    /// it inline. Pure over the snapshots; the interval/log mutations happen
    /// shell-side while driving.
    pub fn plan_link_reports(&self, peers: &[LinkReportSnapshot]) -> Vec<MmpAction> {
        let mut actions = Vec::new();
        // Logs first: the operator log reads `cumulative_packets_sent`, which the
        // report sends advance (send_encrypted_link_message -> sender.record_sent),
        // so the logged tx_pkts excludes this tick's reports. build_report
        // touches no log-read field, so ordering the logs before the builds
        // changes nothing else.
        for snap in peers {
            if snap.log_due {
                actions.push(MmpAction::LogLink { peer: snap.peer });
            }
        }
        for snap in peers {
            if snap.mode == MmpMode::Full && snap.send_sr && snap.sr_due {
                actions.push(MmpAction::SendLinkReport {
                    peer: snap.peer,
                    kind: LinkReportKind::Sender,
                });
            }
        }
        for snap in peers {
            if snap.mode != MmpMode::Minimal && snap.send_rr && snap.rr_due {
                actions.push(MmpAction::SendLinkReport {
                    peer: snap.peer,
                    kind: LinkReportKind::Receiver,
                });
            }
        }
        actions
    }
}
