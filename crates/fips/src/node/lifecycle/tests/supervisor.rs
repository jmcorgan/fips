//! What the state machine makes of a running node whose transports exit.

use super::*;

/// The transport `n`.
fn transport(n: u32) -> Child {
    Child::Transport(TransportId::new(n))
}

/// A machine that ran with `transports` transports and a DNS responder, and
/// has since lost every transport.
fn faulted(transports: u32) -> SupervisorFsm {
    let up = (1..=transports).map(transport).chain([Child::Dns]);
    let mut fsm = SupervisorFsm::running_with(up);
    for n in 1..=transports {
        fsm.step(Event::ChildExited {
            child: transport(n),
        });
    }
    assert!(
        matches!(
            fsm.state(),
            SupState::Running {
                health: Health::Faulted { .. }
            }
        ),
        "precondition: every transport exited: {:?}",
        fsm.state()
    );
    fsm
}

/// The one action of a machine that publishes `state`.
fn publishes(state: NodeState) -> Vec<Action> {
    vec![Action::PublishState(state)]
}

#[test]
fn a_faulted_machine_still_plans_a_stop_and_a_drain() {
    let teardown = vec![Action::StopChild(Child::Dns)];

    assert_eq!(
        faulted(1).step(Event::Stop),
        teardown,
        "defect: a stop of a node with no transport left tears nothing down"
    );

    let mut draining = faulted(1);
    assert!(
        draining
            .step(Event::Drain { deadline_ms: 1 })
            .contains(&Action::BroadcastDisconnect),
        "defect: a node with no transport left does not drain"
    );
    assert_eq!(draining.step(Event::DrainDeadlineElapsed), teardown);
}

#[test]
fn an_exit_after_the_last_transport_is_published_as_faulted_again() {
    let mut fsm = faulted(1);
    assert_eq!(
        fsm.step(Event::ChildExited { child: Child::Dns }),
        publishes(NodeState::Faulted)
    );
    assert_eq!(
        fsm.degraded_children(),
        [transport(1), Child::Dns].into(),
        "defect: the later exit is not counted"
    );
    assert_eq!(
        fsm.step(Event::ChildExited { child: Child::Dns }),
        vec![],
        "defect: one exit is published twice"
    );
}

/// The binder of an exited transport is gone, but an edge it sent before can
/// still be waiting.
#[test]
fn a_presence_edge_after_the_last_transport_exited_never_publishes_failed() {
    let child = transport(1);
    let mut fsm = faulted(1);
    assert_eq!(
        fsm.step(Event::ChildAbsent { child }),
        publishes(NodeState::Faulted),
        "defect: a lost interface moves a faulted node to another state"
    );
    assert_eq!(
        fsm.step(Event::ChildPresent { child }),
        publishes(NodeState::Faulted),
        "defect: a returning interface moves a faulted node to another state"
    );
}

#[test]
fn an_exited_transport_beside_an_absent_one_is_degraded() {
    let mut fsm = SupervisorFsm::running_with([transport(1), transport(2)]);
    fsm.step(Event::ChildAbsent {
        child: transport(1),
    });
    assert_eq!(
        fsm.step(Event::ChildExited {
            child: transport(2)
        }),
        publishes(NodeState::Degraded),
        "defect: a transport waiting for its interface is counted as gone"
    );
    assert_eq!(
        fsm.degraded_children(),
        [transport(1), transport(2)].into(),
        "defect: one of the two reasons is missing"
    );
}
