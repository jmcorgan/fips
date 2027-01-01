//! Tests for `../watch.rs`: the detector's task ends with the node, and one
//! trigger serves every start.

use super::*;
use crate::node::order::{arm, take};
use std::time::Duration;

#[tokio::test]
async fn an_end_aborts_the_task_once_and_records_only_that() {
    let mut watch = Watch::default();
    arm();
    watch.end();
    assert_eq!(
        take(),
        [],
        "defect: an end with no task held is recorded as one"
    );

    let (alive, mut gone) = tokio::sync::oneshot::channel::<()>();
    watch.set(tokio::spawn(async move {
        let _alive = alive;
        std::future::pending::<()>().await;
    }));
    tokio::task::yield_now().await;
    assert!(
        gone.try_recv() == Err(tokio::sync::oneshot::error::TryRecvError::Empty),
        "precondition: the task runs"
    );

    arm();
    watch.end();
    watch.end();
    assert_eq!(
        take(),
        [Mark::WatchEnd],
        "defect: the task's end is not recorded once"
    );
    tokio::time::timeout(Duration::from_secs(5), gone)
        .await
        .expect("defect: the task outlived its end")
        .expect_err("precondition: the task sends nothing");
}

#[tokio::test]
async fn a_poke_is_held_for_whoever_next_waits_on_the_same_trigger() {
    let mut watch = Watch::default();
    let held = watch.trigger();
    watch.end();
    held.poke();
    tokio::time::timeout(Duration::from_secs(5), watch.trigger().poked())
        .await
        .expect("defect: a trigger fetched earlier wakes another detector");
}
