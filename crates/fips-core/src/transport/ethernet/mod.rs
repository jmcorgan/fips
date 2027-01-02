//! What a transport that speaks raw Ethernet frames decides about them.
//!
//! Two kinds of frame travel under the FIPS EtherType: a data frame carries one
//! packet to one MAC address, and a beacon tells everyone on the segment that
//! its sender is there. `wire` has their bytes, `frame` says what a received
//! one is and what may be sent to whom, and `neighbours` keeps who was heard
//! until the node asks. Opening a socket, reading and sending are the host's.

mod frame;
mod neighbours;
mod wire;

pub use frame::{BadMac, Heard, TooSmall, UNBOUND_MTU, buffer_len, destination, hear, payload_mtu};
pub use neighbours::{MAX_NEIGHBOURS, Neighbours, Taken};
pub use wire::{BEACON_SIZE, Beacon, DataFrameError, HEADER_LEN, data_frame};
