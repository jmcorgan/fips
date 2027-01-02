//! The BPF backend: the shutdown pipe its reader thread waits on and, as root on
//! a Mac, the drop count and buffer size of a bound descriptor. It compiles on
//! macOS only, as the file it tests does.

use super::*;

// -----------------------------------------------------------------------
// BPF statistics
// -----------------------------------------------------------------------

/// `BIOCGSTATS` answers on a bound descriptor, so the drop count the
/// congestion sample reads is the kernel's and not an ioctl error. Run
/// with `sudo cargo test --lib bpf_drop_count -- --ignored`.
#[test]
#[ignore = "needs root: opens a BPF device"]
fn bpf_drop_count_reads_a_bound_descriptor() {
    let fd = FdGuard(open_bpf_device().expect("open a BPF device"));
    bind_to_interface(fd.0, "lo0").expect("bind to lo0");
    assert_eq!(bpf_drop_count(fd.0).expect("BIOCGSTATS"), 0);
}

// -----------------------------------------------------------------------
// BPF buffer size
// -----------------------------------------------------------------------

/// A descriptor sized as `open` sizes it is granted more than the 4 KiB
/// macOS gives by default, which holds two or three full frames and
/// overflowed under any burst. Run with
/// `sudo cargo test --lib bpf_buffer -- --ignored`.
#[test]
#[ignore = "needs root: opens a BPF device"]
fn a_descriptor_is_granted_more_than_the_default_bpf_buffer() {
    let fd = FdGuard(open_bpf_device().expect("open a BPF device"));
    set_bpf_buflen(fd.0, BPF_BUFLEN_REQUEST).expect("BIOCSBLEN before binding");
    bind_to_interface(fd.0, "lo0").expect("bind to lo0");
    let granted = get_bpf_buflen(fd.0).expect("BIOCGBLEN");
    assert!(
        granted > 4096,
        "the kernel granted {granted} bytes, no more than the 4 KiB default"
    );
    assert!(granted <= BPF_BUFLEN_REQUEST as usize);
}

// -----------------------------------------------------------------------
// Shutdown pipe signaling
//
// Verifies the self-pipe pattern used to wake the BPF reader thread.
// -----------------------------------------------------------------------

/// Returns true if `fd` is readable within the given timeout (0 = poll).
fn fd_is_readable(fd: RawFd, timeout_ms: i64) -> bool {
    unsafe {
        let mut tv = libc::timeval {
            tv_sec: timeout_ms / 1000,
            tv_usec: ((timeout_ms % 1000) * 1000) as i32,
        };
        let mut read_fds: libc::fd_set = std::mem::zeroed();
        libc::FD_ZERO(&mut read_fds);
        libc::FD_SET(fd, &mut read_fds);
        let ret = libc::select(
            fd + 1,
            &mut read_fds,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut tv,
        );
        ret > 0 && libc::FD_ISSET(fd, &read_fds)
    }
}

#[test]
fn test_shutdown_pipe_initially_not_readable() {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (read_fd, write_fd) = (fds[0], fds[1]);

    let readable = fd_is_readable(read_fd, 0);
    unsafe {
        libc::close(read_fd);
        libc::close(write_fd);
    }
    assert!(
        !readable,
        "pipe read end should not be readable before write"
    );
}

#[test]
fn test_shutdown_pipe_readable_after_write() {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (read_fd, write_fd) = (fds[0], fds[1]);

    unsafe {
        libc::write(write_fd, b"x".as_ptr() as *const libc::c_void, 1);
    }

    let readable = fd_is_readable(read_fd, 0);
    unsafe {
        libc::close(read_fd);
        libc::close(write_fd);
    }
    assert!(readable, "pipe read end should be readable after write");
}
