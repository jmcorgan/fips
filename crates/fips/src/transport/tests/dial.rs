//! Opening a connection in a test, the way the node opens one: ask the
//! transport to connect, wait until it says how that ended, and only then
//! send. Used by the tests of TCP, Tor and Nym, in this directory and in
//! theirs.

use super::nym::NymTransport;
use super::tcp::TcpTransport;
use super::tor::TorTransport;
use super::{ConnectionState, TransportError, TransportHandle};
use fips_core::transport::TransportAddr;
use std::time::{Duration, Instant};

/// Longest wait for a connect to end. Real time, so a paused test clock cannot
/// use it up while the sockets are still connecting, and above the default
/// connect timeout of TCP, so a connect that fails gives its own reason.
const LIMIT: Duration = Duration::from_secs(10);

/// A transport that opens a connection in the background.
pub(crate) trait Dials {
    /// Start a connect to `to`.
    async fn dial(&self, to: &TransportAddr) -> Result<(), TransportError>;
    /// How the connect to `to` stands. Takes a finished one into the pool.
    fn state(&self, to: &TransportAddr) -> ConnectionState;
}

macro_rules! dials {
    ($($transport:ty),+) => {$(
        impl Dials for $transport {
            async fn dial(&self, to: &TransportAddr) -> Result<(), TransportError> {
                self.connect_async(to).await
            }

            fn state(&self, to: &TransportAddr) -> ConnectionState {
                self.connection_state_sync(to)
            }
        }
    )+};
}

dials!(TcpTransport, TorTransport, NymTransport);

impl Dials for TransportHandle {
    async fn dial(&self, to: &TransportAddr) -> Result<(), TransportError> {
        self.connect(to).await
    }

    fn state(&self, to: &TransportAddr) -> ConnectionState {
        self.connection_state(to)
    }
}

/// Ask how the connect to `to` stands until it is no longer running, and
/// return the first other answer.
pub(crate) async fn settled(t: &impl Dials, to: &TransportAddr) -> ConnectionState {
    let start = Instant::now();
    loop {
        match t.state(to) {
            ConnectionState::Connecting => assert!(
                start.elapsed() < LIMIT,
                "precondition: the connect to {to} never ended"
            ),
            other => return other,
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// Connect `t` to `to`, and return once the connection is pooled.
pub(crate) async fn connected(t: &impl Dials, to: &TransportAddr) {
    t.dial(to).await.expect("precondition: a connect starts");
    assert_eq!(
        settled(t, to).await,
        ConnectionState::Connected,
        "precondition: the connect to {to} succeeds"
    );
}

/// Connect `t` to `to`, which must fail, and return the reason given.
pub(crate) async fn failed(t: &impl Dials, to: &TransportAddr) -> String {
    t.dial(to).await.expect("precondition: a connect starts");
    match settled(t, to).await {
        ConnectionState::Failed(reason) => reason,
        other => panic!("the connect to {to} should have failed, and is {other:?}"),
    }
}
