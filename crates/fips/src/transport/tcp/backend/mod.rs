//! The socket code of the TCP transport: what listens, dials, reads and writes.
//!
//! It asks the table of connections, through the [pool](crate::transport::pool), and does
//! what it is told. It decides nothing about who may join, how long a peer may
//! stay silent or which frame goes out next.

mod accept;
mod conn;
mod dial;
mod socket;

pub(super) use accept::{AcceptConfig, accept_loop};
pub(super) use conn::log_closed;
#[cfg(test)]
pub(super) use conn::{start_connection, tcp_receive_loop, tcp_send_loop};
pub(super) use dial::Dialler;
#[cfg(test)]
pub(super) use dial::connect_to_any_addr;
