//! What a transport over UDP decides about the datagrams it sends.
//!
//! `family` says which of IPv4 and IPv6 a socket can send to. Binding a socket,
//! sending and looking up names are the host's.

mod family;

pub use family::{WrongFamily, dial_addr, pick, reaches};
