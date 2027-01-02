//! What a transport that speaks raw Ethernet frames decides about them.
//!
//! Two kinds of frame travel under the FIPS EtherType: a data frame carries one
//! packet to one MAC address, and a beacon tells everyone on the segment that
//! its sender is there. `wire` has their bytes, `frame` says what a received
//! one is and what may be sent to whom, `neighbours` keeps who was heard
//! until the node asks, and `loops` says when to beacon and when a socket that
//! keeps failing is given up. Opening a socket, reading, sending and waiting are
//! the host's.

mod frame;
mod loops;
mod neighbours;
mod wire;

pub use frame::{BadMac, Heard, TooSmall, UNBOUND_MTU, buffer_len, destination, hear, payload_mtu};
pub use loops::{BeaconFailed, Beacons, ReadFailed, Reads};
pub use neighbours::{MAX_NEIGHBOURS, Neighbours, Taken};
pub use wire::{BEACON_SIZE, Beacon, DataFrameError, HEADER_LEN, data_frame};
