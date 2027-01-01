//! The seams an embedder or a test arms on a node before its start: who is
//! handed each UDP listen socket, whose BLE radio the node drives, and how
//! often a test's node ticks.
//!
//! What each seam promises an embedder is on the `Node` methods that arm it,
//! `enable_app_owned_udp_fd` and `enable_app_owned_ble_radio`. An armed seam
//! stays armed across a stop.

#[cfg(all(ble_available, any(target_os = "android", test)))]
use std::sync::Arc;

#[cfg(unix)]
use crate::node::AppOwnedUdpSocket;
#[cfg(all(ble_available, any(target_os = "android", test)))]
use crate::transport::ble::io_android::BleRadioSlot;

/// The seams armed on the node, each `None` until it is, and what a test build
/// notes of the sessions that end.
#[derive(Default)]
pub(in crate::node) struct Seams {
    /// Sender for each UDP listen socket the transport spawn binds — its raw
    /// fd and the instance name it was configured under — armed by
    /// [`Node::enable_app_owned_udp_fd`](crate::Node::enable_app_owned_udp_fd)
    /// and fired from the transport-spawn arm of `start()` once the socket is
    /// bound. `None` unless the embedder armed it.
    #[cfg(unix)]
    udp_fd_tx: Option<std::sync::mpsc::Sender<AppOwnedUdpSocket>>,

    /// Slot the embedder installs its BLE radio into, armed by
    /// [`Node::enable_app_owned_ble_radio`](crate::Node::enable_app_owned_ble_radio).
    /// `None` unless armed.
    ///
    /// Gated on the BLE transport existing *and* on its backend being the
    /// embedder-supplied one — the same condition
    /// `transport::ble::io_android` itself is compiled under, so the seam is
    /// absent on platforms whose radio is opened in process, and present in a
    /// test build so its contract is covered on an ordinary runner.
    #[cfg(all(ble_available, any(target_os = "android", test)))]
    ble_radio: Option<Arc<BleRadioSlot>>,

    /// The tick period `Node::tick_period` returns instead of
    /// [`TICK`](crate::node::TICK), so a test can stop the receive loop
    /// ticking again after its first tick. Only the loop's interval reads it;
    /// the rekey, probe and timeout bounds derived from the tick stay at
    /// `TICK`.
    #[cfg(test)]
    tick: Option<std::time::Duration>,

    /// Each session that ended, in order, since a test last took them.
    #[cfg(test)]
    gone: Vec<crate::node::session::Gone>,
}

impl Seams {
    /// Arm the UDP seam and give its receiver. A second arming replaces the
    /// first, whose receiver then hears nothing more.
    #[cfg(unix)]
    pub(in crate::node) fn arm_udp(&mut self) -> std::sync::mpsc::Receiver<AppOwnedUdpSocket> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.udp_fd_tx = Some(tx);
        rx
    }

    /// Hand the listen socket `fd` of the UDP instance `name` to the
    /// embedder, if it armed the seam. One that has dropped its receiver is
    /// not told.
    #[cfg(unix)]
    pub(in crate::node) fn hand_udp(&self, name: Option<&str>, fd: std::os::unix::io::RawFd) {
        if let Some(tx) = &self.udp_fd_tx {
            let _ = tx.send(AppOwnedUdpSocket {
                instance: name.map(str::to_string),
                fd,
            });
        }
    }

    /// Arm the BLE seam and give its slot. A second arming gives the same
    /// slot, which may already hold the embedder's radio.
    #[cfg(all(ble_available, any(target_os = "android", test)))]
    pub(in crate::node) fn arm_ble(&mut self) -> Arc<BleRadioSlot> {
        Arc::clone(
            self.ble_radio
                .get_or_insert_with(|| Arc::new(BleRadioSlot::new())),
        )
    }

    /// The BLE seam's slot, if the embedder armed it.
    #[cfg(all(ble_available, any(target_os = "android", test)))]
    pub(in crate::node) fn ble(&self) -> Option<&Arc<BleRadioSlot>> {
        self.ble_radio.as_ref()
    }

    /// The tick period a test set.
    #[cfg(test)]
    pub(in crate::node) fn tick(&self) -> Option<std::time::Duration> {
        self.tick
    }

    /// Have the receive loop tick every `period`.
    #[cfg(test)]
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(in crate::node) fn set_tick(&mut self, period: std::time::Duration) {
        self.tick = Some(period);
    }

    /// Note that a session has ended.
    #[cfg(test)]
    pub(in crate::node) fn session_gone(&mut self, gone: crate::node::session::Gone) {
        self.gone.push(gone);
    }

    /// The sessions that ended since this was last asked, in order.
    #[cfg(test)]
    pub(in crate::node) fn take_gone(&mut self) -> Vec<crate::node::session::Gone> {
        std::mem::take(&mut self.gone)
    }
}
