//! The BPF backend: splitting a read into frames, the `bpf_hdr` layout it
//! relies on, the shutdown pipe its reader thread waits on, and, as root on a
//! Mac, the drop count and buffer size of a bound descriptor. It compiles on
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
// bpf_wordalign
// -----------------------------------------------------------------------

#[test]
fn test_bpf_wordalign_already_aligned() {
    assert_eq!(bpf_wordalign(0), 0);
    assert_eq!(bpf_wordalign(4), 4);
    assert_eq!(bpf_wordalign(8), 8);
    assert_eq!(bpf_wordalign(20), 20);
}

#[test]
fn test_bpf_wordalign_rounds_up() {
    assert_eq!(bpf_wordalign(1), 4);
    assert_eq!(bpf_wordalign(2), 4);
    assert_eq!(bpf_wordalign(3), 4);
    assert_eq!(bpf_wordalign(5), 8);
    assert_eq!(bpf_wordalign(21), 24);
}

// -----------------------------------------------------------------------
// parse_next_frame helpers
// -----------------------------------------------------------------------

/// Build a single BPF packet in a buffer.
///
/// Layout:
///   [0..20]  BpfHeader  (bh_hdrlen = 20)
///   [20..26] dst_mac
///   [26..32] src_mac
///   [32..34] ethertype (0x0800)
///   [34..]   payload
///   [..]     zero padding to BPF_WORDALIGN boundary
fn make_bpf_packet(src_mac: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let cap_len = ETH_HDRLEN + payload.len();
    let hdr = BpfHeader {
        bh_tstamp_sec: 0,
        bh_tstamp_usec: 0,
        bh_caplen: cap_len as u32,
        bh_datalen: cap_len as u32,
        bh_hdrlen: std::mem::size_of::<BpfHeader>() as u16,
        _pad: 0,
    };
    let hdr_size = std::mem::size_of::<BpfHeader>();
    let total = bpf_wordalign(hdr_size + cap_len);
    let mut buf = vec![0u8; total];

    // Write header
    unsafe {
        std::ptr::copy_nonoverlapping(
            &hdr as *const BpfHeader as *const u8,
            buf.as_mut_ptr(),
            hdr_size,
        );
    }

    // Write Ethernet header: dst(6) + src(6) + ethertype(2)
    let frame_start = hdr_size;
    buf[frame_start..frame_start + 6].copy_from_slice(&[0xff; 6]); // dst = broadcast
    buf[frame_start + 6..frame_start + 12].copy_from_slice(&src_mac);
    buf[frame_start + 12] = 0x08;
    buf[frame_start + 13] = 0x00;

    // Write payload
    buf[frame_start + ETH_HDRLEN..frame_start + ETH_HDRLEN + payload.len()]
        .copy_from_slice(payload);

    buf
}

// -----------------------------------------------------------------------
// parse_next_frame
// -----------------------------------------------------------------------

#[test]
fn test_parse_next_frame_single() {
    let src_mac = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let payload = b"hello world";
    let buf = make_bpf_packet(src_mac, payload);

    let mut out_buf = vec![0u8; 1500];
    let mut offset = 0usize;
    let len = buf.len();

    let result = parse_next_frame(&buf, &mut offset, len, &mut out_buf)
        .expect("should return Some")
        .expect("should be Ok");

    assert_eq!(result.0, payload.len());
    assert_eq!(result.1, src_mac);
    assert_eq!(&out_buf[..result.0], payload);
    // offset should have advanced past this frame
    assert!(offset > 0);
}

#[test]
fn test_parse_next_frame_two_frames() {
    let src1 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let src2 = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let payload1 = b"first";
    let payload2 = b"second";

    let mut buf = make_bpf_packet(src1, payload1);
    buf.extend_from_slice(&make_bpf_packet(src2, payload2));
    let len = buf.len();

    let mut out_buf = vec![0u8; 1500];
    let mut offset = 0usize;

    // First frame
    let (n1, mac1) = parse_next_frame(&buf, &mut offset, len, &mut out_buf)
        .expect("Some")
        .expect("Ok");
    assert_eq!(mac1, src1);
    assert_eq!(&out_buf[..n1], payload1);

    // Second frame
    let (n2, mac2) = parse_next_frame(&buf, &mut offset, len, &mut out_buf)
        .expect("Some")
        .expect("Ok");
    assert_eq!(mac2, src2);
    assert_eq!(&out_buf[..n2], payload2);

    // Buffer exhausted
    assert!(parse_next_frame(&buf, &mut offset, len, &mut out_buf).is_none());
}

#[test]
fn test_parse_next_frame_empty_buffer() {
    let buf = vec![0u8; 0];
    let mut out_buf = vec![0u8; 1500];
    let mut offset = 0usize;
    assert!(parse_next_frame(&buf, &mut offset, 0, &mut out_buf).is_none());
}

#[test]
fn test_parse_next_frame_offset_at_end() {
    let buf = vec![0u8; 64];
    let mut out_buf = vec![0u8; 1500];
    let mut offset = 64usize;
    assert!(parse_next_frame(&buf, &mut offset, 64, &mut out_buf).is_none());
}

#[test]
fn test_parse_next_frame_runt_skipped() {
    // Build a packet with cap_len < ETH_HDRLEN (13 bytes — too short for
    // a valid Ethernet header). parse_next_frame should skip it and return None.
    let hdr_size = std::mem::size_of::<BpfHeader>();
    let cap_len: usize = 13; // < ETH_HDRLEN (14)
    let hdr = BpfHeader {
        bh_tstamp_sec: 0,
        bh_tstamp_usec: 0,
        bh_caplen: cap_len as u32,
        bh_datalen: cap_len as u32,
        bh_hdrlen: hdr_size as u16,
        _pad: 0,
    };
    let total = bpf_wordalign(hdr_size + cap_len);
    let mut buf = vec![0u8; total];
    unsafe {
        std::ptr::copy_nonoverlapping(
            &hdr as *const BpfHeader as *const u8,
            buf.as_mut_ptr(),
            hdr_size,
        );
    }

    let mut out_buf = vec![0u8; 1500];
    let mut offset = 0usize;
    // Runt: returns None (skipped, not an error)
    assert!(parse_next_frame(&buf, &mut offset, buf.len(), &mut out_buf).is_none());
}

#[test]
fn test_parse_next_frame_output_buf_truncation() {
    // out_buf smaller than payload — result should be truncated to out_buf size.
    let src_mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
    let payload = b"this payload is longer than the output buffer";
    let bpf_buf = make_bpf_packet(src_mac, payload);
    let len = bpf_buf.len();

    let mut out_buf = vec![0u8; 10]; // deliberately small
    let mut offset = 0usize;
    let (n, mac) = parse_next_frame(&bpf_buf, &mut offset, len, &mut out_buf)
        .expect("Some")
        .expect("Ok");

    assert_eq!(n, 10);
    assert_eq!(mac, src_mac);
    assert_eq!(&out_buf[..n], &payload[..10]);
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

// -----------------------------------------------------------------------
// BpfHeader layout pin
//
// The `bpf_hdr` wire layout is fixed by the macOS kernel. If `BpfHeader`
// ever drifts (e.g. someone adds a field, or the timestamp field type
// changes), `parse_next_frame` will misread the kernel's frames. Pin
// both the size and the per-field byte offsets so any such drift fails
// at unit-test time rather than as runtime garbage MAC addresses.
// -----------------------------------------------------------------------

#[test]
fn test_bpf_header_layout_matches_kernel() {
    // size_of pinned at type-define site too via `const _: () = assert!`,
    // but repeating here makes the failure mode obvious in test output.
    assert_eq!(std::mem::size_of::<BpfHeader>(), 20);
    // bh_hdrlen lives at offset 16 (4 + 4 + 4 + 4).
    let hdr = BpfHeader {
        bh_tstamp_sec: 0,
        bh_tstamp_usec: 0,
        bh_caplen: 0,
        bh_datalen: 0,
        bh_hdrlen: 0xABCD,
        _pad: 0,
    };
    let bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(&hdr as *const BpfHeader as *const u8, 20) };
    assert_eq!(&bytes[16..18], &0xABCDu16.to_ne_bytes());
}

// -----------------------------------------------------------------------
// parse_next_frame — additional malformed-header rejection cases
// -----------------------------------------------------------------------

#[test]
fn test_parse_next_frame_caplen_exceeds_remaining_buffer() {
    // Build a header that claims more captured data than the buffer
    // actually holds. parse_next_frame should reject (return None)
    // rather than read past the end.
    let hdr_size = std::mem::size_of::<BpfHeader>();
    let claimed_cap_len: usize = 200; // > what's actually in the buffer
    let hdr = BpfHeader {
        bh_tstamp_sec: 0,
        bh_tstamp_usec: 0,
        bh_caplen: claimed_cap_len as u32,
        bh_datalen: claimed_cap_len as u32,
        bh_hdrlen: hdr_size as u16,
        _pad: 0,
    };
    // Allocate only header + 32 bytes — far short of claimed cap_len.
    let mut buf = vec![0u8; hdr_size + 32];
    unsafe {
        std::ptr::copy_nonoverlapping(
            &hdr as *const BpfHeader as *const u8,
            buf.as_mut_ptr(),
            hdr_size,
        );
    }
    let mut out_buf = vec![0u8; 1500];
    let mut offset = 0usize;
    // Truncated frame: returns None (skipped, not an error).
    assert!(parse_next_frame(&buf, &mut offset, buf.len(), &mut out_buf).is_none());
}

// -----------------------------------------------------------------------
// Ethernet-header construction round-trip
//
// Mirrors the byte layout that `send_to` lays down in front of the
// payload, then runs that through `parse_next_frame` to confirm the
// source MAC bytes survive the round trip. Pure data — no actual fd.
// -----------------------------------------------------------------------

#[test]
fn test_ethernet_header_round_trip_via_parse() {
    // Hand-build the Ethernet header the way send_to() does.
    let dst_mac: [u8; 6] = [0xff; 6];
    let src_mac: [u8; 6] = [0x02, 0x00, 0x00, 0x12, 0x34, 0x56];
    let ethertype: u16 = 0x88B5; // local-experimental EtherType
    let payload: &[u8] = b"FIPS-frame-payload";

    // Construct the in-buffer BPF frame the kernel would have written:
    // [bpf_hdr][dst_mac][src_mac][ethertype_be][payload]
    let cap_len = ETH_HDRLEN + payload.len();
    let hdr = BpfHeader {
        bh_tstamp_sec: 0,
        bh_tstamp_usec: 0,
        bh_caplen: cap_len as u32,
        bh_datalen: cap_len as u32,
        bh_hdrlen: std::mem::size_of::<BpfHeader>() as u16,
        _pad: 0,
    };
    let hdr_size = std::mem::size_of::<BpfHeader>();
    let total = bpf_wordalign(hdr_size + cap_len);
    let mut buf = vec![0u8; total];
    unsafe {
        std::ptr::copy_nonoverlapping(
            &hdr as *const BpfHeader as *const u8,
            buf.as_mut_ptr(),
            hdr_size,
        );
    }
    let frame_start = hdr_size;
    buf[frame_start..frame_start + 6].copy_from_slice(&dst_mac);
    buf[frame_start + 6..frame_start + 12].copy_from_slice(&src_mac);
    buf[frame_start + 12..frame_start + 14].copy_from_slice(&ethertype.to_be_bytes());
    buf[frame_start + ETH_HDRLEN..frame_start + ETH_HDRLEN + payload.len()]
        .copy_from_slice(payload);

    // Parse it back.
    let mut out_buf = vec![0u8; 1500];
    let mut offset = 0usize;
    let (n, parsed_src) = parse_next_frame(&buf, &mut offset, buf.len(), &mut out_buf)
        .expect("Some")
        .expect("Ok");

    // The 14-byte Ethernet header is stripped; only the payload survives.
    assert_eq!(n, payload.len());
    assert_eq!(&out_buf[..n], payload);
    // Source MAC is reported directly from bytes [6..12] of the frame.
    assert_eq!(parsed_src, src_mac);
}
