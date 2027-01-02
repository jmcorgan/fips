//! What a transport over UDP decides about its datagrams.
//!
//! `classify` says what a received one is, `reads` how large the buffer for one is
//! and how long to wait after a read that failed, `family` which of IPv4 and IPv6 a
//! socket can send to, and `names` what becomes of a datagram sent to a name. Binding
//! a socket, reading, sending and looking up names are the host's.

pub mod classify;
mod family;
pub mod names;
mod reads;

pub use family::{WrongFamily, dial_addr, pick, reaches};
pub use reads::{Reads, buffer_len};
