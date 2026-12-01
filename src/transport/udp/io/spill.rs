//! Truncation detection from the byte count alone, for a batched receive
//! that does not report `MSG_TRUNC` per datagram.
//!
//! Darwin's `recvmsg_x` copies each datagram into that message's iovecs and,
//! when the datagram is longer than they hold, keeps what fits and discards
//! the rest. It records the cut only in the call-wide flags word, which never
//! reaches user space: each `msghdr_x.msg_flags` comes back without
//! `MSG_TRUNC`, and `msg_datalen` is the number of bytes copied, not the
//! datagram's length (xnu `recvmsg_x`, `bsd/kern/uipc_syscalls.c`). A
//! datagram that exactly fills its buffer and one that was cut to fit it
//! therefore look the same.
//!
//! So each receive buffer is followed by a one-byte spill iovec. A datagram
//! that fits its buffer leaves the spill byte alone; one longer than the
//! buffer reaches it, and the byte count says so. The spill byte's contents
//! are never read.

/// The iovec pair one datagram is received into: `buf`, then `spill`.
pub(super) fn spill_iovecs(buf: &mut [u8], spill: &mut [u8; 1]) -> [libc::iovec; 2] {
    [
        libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        },
        libc::iovec {
            iov_base: spill.as_mut_ptr() as *mut libc::c_void,
            iov_len: spill.len(),
        },
    ]
}

/// Split `received`, the bytes copied into a buffer of `buf_len` bytes and
/// its spill byte, into the datagram's length within the buffer and whether
/// the datagram was longer than the buffer.
pub(super) fn split_received(received: usize, buf_len: usize) -> (usize, bool) {
    (received.min(buf_len), received > buf_len)
}

#[cfg(test)]
#[path = "tests/spill.rs"]
mod tests;
