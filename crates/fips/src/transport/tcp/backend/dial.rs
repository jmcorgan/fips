//! Dialling a peer.

use crate::transport::TransportError;
use fips_core::transport::{TransportAddr, TransportId};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tracing::debug;

/// Connect to the first reachable of a peer's resolved addresses within one timeout.
pub(crate) async fn connect_to_any_addr(
    transport_id: TransportId,
    remote_addr: &TransportAddr,
    socket_addrs: &[SocketAddr],
    timeout_ms: u64,
) -> Result<TcpStream, TransportError> {
    if socket_addrs.is_empty() {
        return Err(TransportError::InvalidAddress(format!(
            "DNS resolution returned no addresses for {}",
            remote_addr
        )));
    }

    // Try candidates in resolver order within one overall connection timeout.
    match tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        TcpStream::connect(socket_addrs),
    )
    .await
    {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => {
            // Tokio returns the last candidate's error; keep it in the log,
            // since the returned variant does not carry it.
            debug!(
                transport_id = %transport_id,
                remote_addr = %remote_addr,
                error = %error,
                "TCP connect failed"
            );
            Err(TransportError::ConnectionRefused)
        }
        Err(_) => Err(TransportError::Timeout),
    }
}
