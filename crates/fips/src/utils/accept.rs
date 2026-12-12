//! Accept the next connection on a listening socket without spinning on an
//! error that will recur at once.
//!
//! A listener whose accept fails for want of a descriptor (`EMFILE`,
//! `ENFILE`) or of kernel memory stays readable while a connection waits, so
//! a loop that logs and retries at once calls accept again immediately, fails
//! the same way, and floods the log for as long as the shortage lasts. Every
//! accept loop in the daemon goes through [`next`], so the pause is decided
//! in one place.

use std::io::{Error, ErrorKind};
use std::time::Duration;
use tracing::warn;

/// How long an accept loop waits after an error a retry would meet again.
///
/// Long enough that a lasting shortage costs one log line a second rather
/// than one per retry, and short enough that the socket serves again within a
/// second of a descriptor coming free.
pub(crate) const ACCEPT_PAUSE: Duration = Duration::from_secs(1);

/// Accept the next connection, retrying past errors.
///
/// `accept` is one call of the listener's own accept. `what` names the socket
/// in the warning each failure logs. An error that belongs to the one
/// connection being accepted (it was aborted or reset before the accept
/// returned) is retried at once, since the next connection is unaffected.
/// Any other error is retried after [`ACCEPT_PAUSE`]: those include running
/// out of descriptors, which persists until something else lets one go.
pub(crate) async fn next<T, F>(what: &'static str, mut accept: impl FnMut() -> F) -> T
where
    F: Future<Output = Result<T, Error>>,
{
    loop {
        match accept().await {
            Ok(conn) => return conn,
            Err(error) => {
                warn!(error = %error, "{what} accept failed");
                if pauses(&error) {
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                }
            }
        }
    }
}

/// Whether a retry after `error` must wait rather than run at once.
fn pauses(error: &Error) -> bool {
    !matches!(
        error.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::Interrupted
    )
}

#[cfg(all(test, unix))]
#[path = "tests/accept.rs"]
mod tests;
