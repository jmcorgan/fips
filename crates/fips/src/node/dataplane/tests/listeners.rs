//! Unit tests of [`Listeners`]: `end` waits until each held task is gone,
//! and dropping the guard aborts what it holds.

use super::Listeners;
use std::time::Duration;

/// `end` returns only once the task is gone, so what the task owned has
/// been dropped by then.
#[tokio::test]
async fn end_waits_until_the_task_has_dropped_what_it_owns() {
    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
    let mut listeners = Listeners::default();
    listeners.hold(tokio::spawn(async move {
        let _owned = tx;
        std::future::pending::<()>().await;
    }));
    assert_eq!(listeners.len(), 1);
    listeners.end().await;
    assert!(matches!(
        rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Closed)
    ));
}

/// Dropping without `end` still ends the task.
#[tokio::test]
async fn dropping_aborts() {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let mut listeners = Listeners::default();
    listeners.hold(tokio::spawn(async move {
        let _owned = tx;
        std::future::pending::<()>().await;
    }));
    drop(listeners);
    // The sender goes when the aborted task is dropped. Bounded, so a
    // regression in the `Drop` abort fails here rather than hanging.
    assert!(
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("the aborted task never dropped its sender")
            .is_err()
    );
}
