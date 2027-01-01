//! The socket code of the TCP transport: what listens, reads and writes, and
//! what sets a socket up.

mod accept;
mod conn;
mod dial;
mod socket;

pub(super) use accept::{AcceptConfig, accept_loop};
pub(super) use conn::{tcp_receive_loop, tcp_send_loop};
pub(super) use dial::connect_to_any_addr;
pub(super) use socket::{configure_socket, read_mss_mtu};
