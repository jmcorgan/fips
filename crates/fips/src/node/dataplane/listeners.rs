//! The accept loops of the node's local sockets, ended with the receive loop.
//!
//! The control socket, the IPv6 adapter's status socket and the native API
//! socket each run an accept loop in a task of its own. Each loop owns its
//! listener, and the listener removes its socket file when dropped. Left
//! alone, a loop runs until the runtime ends, so in a process that stops a
//! node and starts another on the same runtime, as an app embedding the node
//! does, the old loop keeps the old socket. It answers from a node that is
//! gone, and the new node finds the path in use and cannot bind it.
//!
//! The receive loop holds them here and closes them when it returns, so the
//! sockets live exactly as long as the node serves.

use tokio::task::JoinHandle;

/// The running accept loops. Dropping this aborts them; [`Listeners::end`]
/// also waits until they are gone.
#[derive(Default)]
pub(in crate::node) struct Listeners(Vec<JoinHandle<()>>);

impl Listeners {
    /// Hold `task` until the receive loop ends.
    pub(in crate::node) fn hold(&mut self, task: JoinHandle<()>) {
        self.0.push(task);
    }

    /// End every loop and wait until each is gone, so its listener has been
    /// dropped and its socket file removed when this returns. A start that
    /// follows can bind the same paths.
    pub(in crate::node) async fn end(mut self) {
        for task in std::mem::take(&mut self.0) {
            task.abort();
            // A cancelled task's error is the expected outcome; a panicked
            // one has already been reported by the runtime.
            let _ = task.await;
        }
    }

    /// How many loops are held.
    #[cfg(test)]
    pub(in crate::node) fn len(&self) -> usize {
        self.0.len()
    }
}

impl Drop for Listeners {
    /// Abort what [`Listeners::end`] did not, when the receive loop's
    /// future is dropped instead of returning.
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Listeners;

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
        // The sender goes when the aborted task is dropped.
        assert!(rx.await.is_err());
    }
}
