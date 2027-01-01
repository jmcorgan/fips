//! Tests for the sans-IO MMP reporting decision core.

use crate::proto::mmp::{
    LinkReportKind, LinkReportSnapshot, Mmp, MmpAction, MmpMode, PeerLivenessSnapshot,
};
use crate::testutil::make_node_addr;

/// Build a liveness snapshot for `peer` with the three pre-evaluated predicates.
fn snap(
    peer: u8,
    time_dead: bool,
    rekey_active: bool,
    heartbeat_due: bool,
) -> PeerLivenessSnapshot {
    PeerLivenessSnapshot {
        peer: make_node_addr(peer),
        time_dead,
        rekey_active,
        heartbeat_due,
    }
}

#[test]
fn empty_snapshot_set_yields_no_actions() {
    let mmp = Mmp::new();
    assert!(mmp.plan_heartbeats(&[]).is_empty());
}

#[test]
fn dead_peer_is_reaped_and_not_heartbeated() {
    let mmp = Mmp::new();
    // time_dead, no rekey, heartbeat also nominally due: reap wins, no heartbeat.
    let actions = mmp.plan_heartbeats(&[snap(0x11, true, false, true)]);
    assert_eq!(actions.len(), 1);
    assert!(matches!(actions[0], MmpAction::ReapPeer { peer } if peer == make_node_addr(0x11)));
}

#[test]
fn rekey_active_suppresses_reap_even_when_dead() {
    let mmp = Mmp::new();
    // time_dead but rekey in flight → not reaped; heartbeat still gated on due.
    let actions = mmp.plan_heartbeats(&[snap(0x22, true, true, false)]);
    assert!(actions.is_empty());
}

#[test]
fn rekey_active_and_dead_and_due_sends_heartbeat_not_reap() {
    let mmp = Mmp::new();
    // Rekey suppresses the reap; the peer is alive for scheduling and due.
    let actions = mmp.plan_heartbeats(&[snap(0x23, true, true, true)]);
    assert_eq!(actions.len(), 1);
    assert!(matches!(actions[0], MmpAction::Heartbeat { peer } if peer == make_node_addr(0x23)));
}

#[test]
fn alive_due_peer_gets_heartbeat() {
    let mmp = Mmp::new();
    let actions = mmp.plan_heartbeats(&[snap(0x33, false, false, true)]);
    assert_eq!(actions.len(), 1);
    assert!(matches!(actions[0], MmpAction::Heartbeat { peer } if peer == make_node_addr(0x33)));
}

#[test]
fn alive_peer_not_due_yields_no_action() {
    let mmp = Mmp::new();
    assert!(
        mmp.plan_heartbeats(&[snap(0x44, false, false, false)])
            .is_empty()
    );
}

#[test]
fn reaps_precede_heartbeats_in_returned_order() {
    let mmp = Mmp::new();
    // Mixed set in peer order: alive-due, dead, alive-due, dead. The returned
    // Vec must group all reaps first, then all heartbeats (the pre-refactor
    // two-loop order).
    let actions = mmp.plan_heartbeats(&[
        snap(0x01, false, false, true),
        snap(0x02, true, false, false),
        snap(0x03, false, false, true),
        snap(0x04, true, false, false),
    ]);
    assert_eq!(actions.len(), 4);
    assert!(matches!(actions[0], MmpAction::ReapPeer { peer } if peer == make_node_addr(0x02)));
    assert!(matches!(actions[1], MmpAction::ReapPeer { peer } if peer == make_node_addr(0x04)));
    assert!(matches!(actions[2], MmpAction::Heartbeat { peer } if peer == make_node_addr(0x01)));
    assert!(matches!(actions[3], MmpAction::Heartbeat { peer } if peer == make_node_addr(0x03)));
}

// ===========================================================================
// plan_link_reports — link-layer report fan-out
// ===========================================================================

/// Build a link-report snapshot for `peer` with the mode, profile flags, and
/// pre-evaluated timing gates.
#[allow(clippy::too_many_arguments)]
fn link_snap(
    peer: u8,
    mode: MmpMode,
    send_sr: bool,
    send_rr: bool,
    sr_due: bool,
    rr_due: bool,
    log_due: bool,
) -> LinkReportSnapshot {
    LinkReportSnapshot {
        peer: make_node_addr(peer),
        mode,
        send_sr,
        send_rr,
        sr_due,
        rr_due,
        log_due,
    }
}

#[test]
fn link_empty_snapshot_set_yields_no_actions() {
    let mmp = Mmp::new();
    assert!(mmp.plan_link_reports(&[]).is_empty());
}

#[test]
fn link_full_mode_emits_sender_then_receiver() {
    let mmp = Mmp::new();
    let actions = mmp.plan_link_reports(&[link_snap(
        0x11,
        MmpMode::Full,
        true,
        true,
        true,
        true,
        false,
    )]);
    assert_eq!(actions.len(), 2);
    assert!(matches!(
        actions[0],
        MmpAction::SendLinkReport { peer, kind: LinkReportKind::Sender } if peer == make_node_addr(0x11)
    ));
    assert!(matches!(
        actions[1],
        MmpAction::SendLinkReport { peer, kind: LinkReportKind::Receiver } if peer == make_node_addr(0x11)
    ));
}

#[test]
fn link_lightweight_mode_emits_receiver_only() {
    let mmp = Mmp::new();
    let actions = mmp.plan_link_reports(&[link_snap(
        0x22,
        MmpMode::Lightweight,
        true,
        true,
        true,
        true,
        false,
    )]);
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        actions[0],
        MmpAction::SendLinkReport { peer, kind: LinkReportKind::Receiver } if peer == make_node_addr(0x22)
    ));
}

#[test]
fn link_minimal_mode_emits_no_reports() {
    let mmp = Mmp::new();
    let actions = mmp.plan_link_reports(&[link_snap(
        0x33,
        MmpMode::Minimal,
        true,
        true,
        true,
        true,
        false,
    )]);
    assert!(actions.is_empty());
}

#[test]
fn link_send_sr_false_suppresses_sender_report() {
    let mmp = Mmp::new();
    // Full mode, sender due, but the profile does not provide the SenderReport.
    let actions = mmp.plan_link_reports(&[link_snap(
        0x44,
        MmpMode::Full,
        false,
        true,
        true,
        true,
        false,
    )]);
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        actions[0],
        MmpAction::SendLinkReport { peer, kind: LinkReportKind::Receiver } if peer == make_node_addr(0x44)
    ));
}

#[test]
fn link_send_rr_false_suppresses_receiver_report() {
    let mmp = Mmp::new();
    // Full mode, receiver due, but the profile does not provide the ReceiverReport.
    let actions = mmp.plan_link_reports(&[link_snap(
        0x55,
        MmpMode::Full,
        true,
        false,
        true,
        true,
        false,
    )]);
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        actions[0],
        MmpAction::SendLinkReport { peer, kind: LinkReportKind::Sender } if peer == make_node_addr(0x55)
    ));
}

#[test]
fn link_not_due_yields_no_reports() {
    let mmp = Mmp::new();
    // Full mode, profiles provide both, but neither interval is due.
    let actions = mmp.plan_link_reports(&[link_snap(
        0x66,
        MmpMode::Full,
        true,
        true,
        false,
        false,
        false,
    )]);
    assert!(actions.is_empty());
}

#[test]
fn link_log_due_emits_log_marker() {
    let mmp = Mmp::new();
    // Minimal mode (no reports), but the operator-log interval is due.
    let actions = mmp.plan_link_reports(&[link_snap(
        0x77,
        MmpMode::Minimal,
        true,
        true,
        false,
        false,
        true,
    )]);
    assert_eq!(actions.len(), 1);
    assert!(matches!(actions[0], MmpAction::LogLink { peer } if peer == make_node_addr(0x77)));
}

#[test]
fn link_actions_are_phase_grouped_logs_senders_receivers() {
    let mmp = Mmp::new();
    // Two Full peers, both due for SR+RR+log. The returned Vec must group all
    // log markers (peer order) FIRST — they read cumulative_packets_sent, which
    // the report sends advance, so the pre-refactor handler logged before any
    // send — then all SenderReports (peer order), then all ReceiverReports.
    let actions = mmp.plan_link_reports(&[
        link_snap(0x01, MmpMode::Full, true, true, true, true, true),
        link_snap(0x02, MmpMode::Full, true, true, true, true, true),
    ]);
    assert_eq!(actions.len(), 6);
    assert!(matches!(actions[0], MmpAction::LogLink { peer } if peer == make_node_addr(0x01)));
    assert!(matches!(actions[1], MmpAction::LogLink { peer } if peer == make_node_addr(0x02)));
    assert!(matches!(
        actions[2],
        MmpAction::SendLinkReport { peer, kind: LinkReportKind::Sender } if peer == make_node_addr(0x01)
    ));
    assert!(matches!(
        actions[3],
        MmpAction::SendLinkReport { peer, kind: LinkReportKind::Sender } if peer == make_node_addr(0x02)
    ));
    assert!(matches!(
        actions[4],
        MmpAction::SendLinkReport { peer, kind: LinkReportKind::Receiver } if peer == make_node_addr(0x01)
    ));
    assert!(matches!(
        actions[5],
        MmpAction::SendLinkReport { peer, kind: LinkReportKind::Receiver } if peer == make_node_addr(0x02)
    ));
}
