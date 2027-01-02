//! How small the packets of a transport may be.

/// Least MTU in bytes a transport may run with, configured or taken from its
/// interface (FRC-1301). A Bluetooth channel whose peer takes
/// less is refused by the same bound.
pub const MTU_FLOOR: u16 = 256;
