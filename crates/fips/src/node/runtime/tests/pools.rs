//! Tests for `../pools.rs`: what the workers of a pool send back reaches the
//! receiver the next receive loop takes, and nobody else's.

use super::*;
use crate::node::decrypt_worker::DecryptFailureReport;
use crate::node::worker_set::{TestWorker, wait_for};
use fips_core::identity::NodeAddr;
use fips_core::transport::{TransportAddr, TransportId};
use std::cell::RefCell;
use tokio::sync::mpsc::error::TryRecvError;

/// What a worker returns for a frame it could not open, told apart by
/// `counter`.
fn failure(counter: u64) -> DecryptWorkerEvent {
    DecryptWorkerEvent::DecryptFailure(DecryptFailureReport {
        source_node_addr: NodeAddr::from_bytes([1; 16]),
        transport_id: TransportId::new(1),
        fmp_counter: counter,
        fmp_replay_highest: 0,
        receiver_idx: 1,
        remote_addr: TransportAddr::from_string("nobody"),
        fmp_flags: 0,
    })
}

/// The counters of the events waiting on `rx`.
fn waiting(rx: &mut UnboundedReceiver<DecryptWorkerEvent>) -> Vec<u64> {
    std::iter::from_fn(|| rx.try_recv().ok())
        .map(|event| match event {
            DecryptWorkerEvent::DecryptFailure(report) => report.fmp_counter,
            DecryptWorkerEvent::Plaintext(_) => panic!("precondition: only failures are sent"),
        })
        .collect()
}

#[test]
fn new_pools_hold_no_worker_and_a_channel_the_decrypt_workers_can_already_answer_on() {
    let mut pools = Pools::default();
    let job = pools.events_tx().clone();
    let _ = job.send(failure(1));
    drop(job);
    let mut taken = pools.take();
    assert!(
        pools.encrypt().is_none() && pools.decrypt().is_none() && taken.reports.1.is_some(),
        "defect: a pool or its reports exist before a start"
    );
    assert_eq!(
        taken.reports.0.try_recv().err(),
        Some(TryRecvError::Empty),
        "defect: the channel that stands in for the reports is not open"
    );
    let (mut rx, idle) = taken.events;
    assert!(
        idle.is_none(),
        "defect: an idle channel is handed out in place of the workers'"
    );
    let (mut again, idle) = pools.take().events;
    assert!(
        pools.events_mut().is_none() && idle.is_some(),
        "defect: the receiver is taken twice"
    );
    assert_eq!(
        again.try_recv().err(),
        Some(TryRecvError::Empty),
        "defect: the channel that stands in for the workers' is not open"
    );
    assert_eq!(waiting(&mut rx), [1], "defect: the event is lost");
    assert_eq!(
        rx.try_recv().err(),
        Some(TryRecvError::Empty),
        "defect: the channel closed with the last job"
    );
}

/// The first start keeps the channel made with the node; one after a receive
/// loop has taken the receiver gets another, and what a job of the earlier
/// run returns does not reach it.
#[test]
fn a_decrypt_pool_answers_on_a_new_channel_only_once_a_loop_has_taken_the_last() {
    let mut pools = Pools::default();
    let made = pools.events_tx().clone();
    let first = pools.build_decrypt(1);
    assert!(
        pools.decrypt().is_none(),
        "defect: a pool is installed before the start has judged it"
    );
    pools.set_decrypt(Some(first));
    assert!(
        pools.decrypt().is_some() && pools.events_tx().same_channel(&made),
        "defect: a first start replaced the channel the node was made with"
    );

    let (mut earlier, _) = pools.take().events;
    pools.staged().decrypt = Some(DecryptWorkerPool::for_test(vec![TestWorker::Run]));
    let _second = pools.build_decrypt(1);
    let _ = made.send(failure(1));
    let _ = pools.events_tx().send(failure(2));
    let (mut rx, None) = pools.take().events else {
        panic!("defect: a second start has no receiver for its loop");
    };
    assert_eq!(
        (waiting(&mut earlier), waiting(&mut rx)),
        (vec![1], vec![2]),
        "defect: the two runs' events are not kept apart"
    );
}

#[test]
fn a_spawned_encrypt_pool_reports_until_its_workers_are_gone_and_a_staged_one_never() {
    let mut pools = Pools::default();
    let plan = || vec![TestWorker::Run, TestWorker::Run, TestWorker::Run];
    pools.staged().encrypt = Some(EncryptWorkerPool::for_test(plan()));
    let staged = pools.build_encrypt(1);
    assert_eq!(
        staged.liveness().worker_count(),
        3,
        "defect: a pool was spawned in place of the staged one"
    );
    assert!(
        pools.take().reports.1.is_some(),
        "defect: a channel was made for reports no worker sends"
    );

    let spawned = pools.build_encrypt(2);
    assert_eq!(
        spawned.liveness().worker_count(),
        2,
        "defect: the pool has not the workers asked for"
    );
    pools.set_encrypt(Some(spawned));
    let (mut reports, None) = pools.take().reports else {
        panic!("defect: no reports to take");
    };
    assert!(
        pools.take().reports.1.is_some(),
        "defect: the reports are taken twice"
    );
    assert_eq!(
        reports.try_recv().err(),
        Some(TryRecvError::Empty),
        "defect: no worker of the pool holds a sender for its reports"
    );
    pools.set_encrypt(None);
    let reports = RefCell::new(reports);
    assert!(
        pools.encrypt().is_none()
            && wait_for(|| {
                reports.borrow_mut().try_recv().err() == Some(TryRecvError::Disconnected)
            }),
        "defect: something other than the workers holds the reports channel open"
    );
}
