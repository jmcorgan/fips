//! How small the packets of a transport may be, and which are too large for it.

/// Least MTU in bytes a transport may run with, configured or taken from its
/// interface (FRC-1301). A Bluetooth channel whose peer takes
/// less is refused by the same bound.
pub const MTU_FLOOR: u16 = 256;

/// A packet larger than its transport takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLarge {
    /// How many bytes it has.
    pub len: usize,
    /// How many the transport takes.
    pub mtu: u16,
}

/// Whether a packet of `len` bytes may go out on a transport whose MTU is `mtu`.
///
/// `mtu` is what the transport reports to the node, so the refusal is what path
/// MTU discovery acts on. It comes before the question of a connection: the node
/// lowers a path's MTU by it, which an answer that there is none would hide.
#[inline]
pub const fn fits(len: usize, mtu: u16) -> Result<(), TooLarge> {
    if len > mtu as usize {
        return Err(TooLarge { len, mtu });
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/mtu.rs"]
mod tests;
