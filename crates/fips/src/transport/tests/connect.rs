//! How a connection comes to be, on the three transports that dial in the
//! background: TCP, Tor and Nym. Only a connect opens one, never a send.
//!
//! Each transport is driven through its handle, as the node does, and seen by
//! what its calls answer and what reaches the far end. The proxied transports
//! dial through the mock SOCKS5 proxy.

use crate::config::{NymConfig, TcpConfig, TorConfig};
use crate::transport::nym::NymTransport;
use crate::transport::socks5::mock::MockSocks5Server;
use crate::transport::tcp::TcpTransport;
use crate::transport::tor::TorTransport;
use crate::transport::{ConnectionState, Lane, TransportError, TransportHandle, packet_channel};
use fips_core::transport::{TransportAddr, TransportId};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;

/// The transports these rules are about.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Tcp,
    Tor,
    Nym,
}

/// A started transport of `kind`. A proxied one dials through `proxy`; TCP
/// ignores it.
async fn started(kind: Kind, proxy: SocketAddr) -> TransportHandle {
    let (tx, _rx) = packet_channel(64);
    let id = TransportId::new(1);
    let mut handle = match kind {
        Kind::Tcp => TransportHandle::Tcp(TcpTransport::new(id, None, TcpConfig::default(), tx)),
        Kind::Tor => {
            let config = TorConfig {
                socks5_addr: Some(proxy.to_string()),
                ..Default::default()
            };
            TransportHandle::Tor(TorTransport::new(id, None, config, tx))
        }
        Kind::Nym => {
            let config = NymConfig {
                socks5_addr: Some(proxy.to_string()),
                startup_timeout_secs: Some(5),
                ..Default::default()
            };
            TransportHandle::Nym(NymTransport::new(id, None, config, tx))
        }
    };
    handle.start().await.unwrap();
    handle
}

/// A started transport of `kind`, the address of a far end that accepts every
/// connection, and how many it has accepted. It keeps each until the other side
/// closes it.
async fn counted(kind: Kind) -> (TransportHandle, TransportAddr, Arc<AtomicUsize>) {
    let far = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = far.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let accepted = count.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = far.accept().await.expect("the far end accepts");
            accepted.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move { tokio::io::copy(&mut stream, &mut tokio::io::sink()).await });
        }
    });
    let proxy = MockSocks5Server::new(to).await.unwrap();
    let handle = started(kind, proxy.addr()).await;
    let _proxy = proxy.spawn();
    (handle, TransportAddr::from_socket_addr(to), count)
}

/// How long a connection that must not be opened is given to reach the far
/// end. One that is opened takes a few milliseconds.
const QUIET: Duration = Duration::from_millis(200);

/// No send opens a connection: each fails at once with `NotConnected`, starts
/// no connect in the background, and the far end, which would have accepted
/// one, sees none.
async fn a_send_with_no_connection_fails_and_opens_none(kind: Kind) {
    let (mut handle, to, accepted) = counted(kind).await;
    let frame = [0; 32];
    let sends = [
        ("send", handle.send(&to, &frame).await),
        ("send_existing", handle.send_existing(&to, &frame).await),
        ("send_lane", handle.send_lane(Lane::Path, &to, &frame).await),
    ];
    for (call, sent) in sends {
        assert!(
            matches!(sent, Err(TransportError::NotConnected)),
            "defect: {kind:?}: {call} with no connection answered {sent:?}"
        );
    }
    assert_eq!(
        handle.connection_state(&to),
        ConnectionState::None,
        "defect: {kind:?}: a send started a connect"
    );
    tokio::time::sleep(QUIET).await;
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        0,
        "defect: {kind:?}: a send opened a connection"
    );
    handle.stop().await.unwrap();
}

/// Each rule on each of the three transports.
macro_rules! on_each {
    ($($kind:ident: $variant:ident),+) => {$(
        mod $kind {
            use super::Kind;

            #[tokio::test]
            async fn a_send_with_no_connection_fails_and_opens_none() {
                super::a_send_with_no_connection_fails_and_opens_none(Kind::$variant).await;
            }
        }
    )+};
}

on_each!(tcp: Tcp, tor: Tor, nym: Nym);
