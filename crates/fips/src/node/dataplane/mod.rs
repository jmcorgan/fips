//! Data plane: the RX `select!` loop and the per-packet forwarding path.
//!
//! Holds the whole hot path in one home: the `select!` run loop
//! (`rx_loop`), transit/local datagram forwarding (`forwarding`), the
//! link-message router (`dispatch`), the RX decrypt path including responder
//! K-bit cutover and address-roam writes (`encrypted`), and the per-peer
//! connected-UDP fast-path socket activation (`connected_udp`), and the
//! transports' mark of the link an active peer is on (`relink`). Each module
//! contributes `impl Node` methods driven by the run loop, except `wait`, a
//! spawned task that reports how long such a task waits for the loop's thread,
//! and `listeners`, the guard in which the run loop holds the local sockets'
//! accept loops and ends them when it returns.

#[cfg(unix)]
pub(crate) mod connected_udp;
mod dispatch;
mod encrypted;
mod forwarding;
mod listeners;
mod relink;
mod rx_loop;
pub(in crate::node) mod wait;

#[cfg(test)]
pub(in crate::node) use encrypted::DECRYPT_FAILURE_THRESHOLD;
#[cfg(test)]
pub(in crate::node) use encrypted::LinkSlot;
