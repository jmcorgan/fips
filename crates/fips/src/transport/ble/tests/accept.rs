//! The BLE accept loop after a failed accept: it waits and accepts again, so a
//! shortage of descriptors that passes does not end inbound links for the rest
//! of the transport's life. The clock is paused, so the waits take no real
//! time.

use super::*;
use crate::transport::packet_channel;
use crate::utils::accept::ACCEPT_PAUSE;
use io::{MockBleIo, MockBleStream};
use std::time::Duration;

/// An acceptor whose first `refusals` accepts fail for want of a descriptor,
/// and whose next yields `inbound`. It counts every accept in `attempts`.
struct Starved {
    refusals: usize,
    inbound: Option<MockBleStream>,
    attempts: Arc<std::sync::atomic::AtomicUsize>,
}

impl io::BleAcceptor for Starved {
    type Stream = MockBleStream;

    async fn accept(&mut self) -> Result<MockBleStream, TransportError> {
        let made = self
            .attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if made < self.refusals {
            return Err(TransportError::Io(std::io::Error::from_raw_os_error(
                libc::EMFILE,
            )));
        }
        match self.inbound.take() {
            Some(stream) => Ok(stream),
            None => std::future::pending().await,
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_accept_loop_outlives_a_descriptor_shortage_and_waits_between_attempts() {
    const REFUSALS: usize = 3;
    let near = BleAddr::parse("hci0/AA:BB:CC:DD:EE:01").unwrap();
    let far = BleAddr::parse("hci0/AA:BB:CC:DD:EE:02").unwrap();
    let (tx, _rx) = packet_channel(8);
    let io = MockBleIo::new("hci0", near.clone());
    let t = BleTransport::new(TransportId::new(1), None, BleConfig::default(), io, tx);
    let (inbound, _far_end) = MockBleStream::pair(near, far.clone(), 2048);
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let acceptor = Starved {
        refusals: REFUSALS,
        inbound: Some(inbound),
        attempts: attempts.clone(),
    };
    let accept = tokio::spawn(accept_loop(
        acceptor,
        Arc::clone(&t.pool),
        t.packet_tx.clone(),
        t.transport_id,
        Arc::clone(&t.stats),
        1,
        None,
        None,
        t.tie_window(),
        Arc::clone(&t.neighbor_buffer),
    ));

    tokio::time::sleep(ACCEPT_PAUSE * REFUSALS as u32 - Duration::from_millis(1)).await;
    assert_eq!(
        attempts.load(std::sync::atomic::Ordering::Relaxed),
        REFUSALS,
        "one attempt per pause while accept fails"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        t.pool.lock().await.get(&far.to_transport_addr()).is_some(),
        "the link waiting when the shortage ended was not taken"
    );
    accept.abort();
}
