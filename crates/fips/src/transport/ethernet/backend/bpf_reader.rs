//! The async wrapper of a BPF descriptor: a thread of its own that reads, and a
//! channel.
//!
//! BPF descriptors do not support kqueue, so the runtime cannot wait for one. A
//! blocking task for each packet was the bottleneck at 84 Mbps, so one thread
//! for each socket loops on a blocking `read()` and feeds the frames through a
//! tokio channel.

use super::bpf::PacketSocket;
use super::bpf_frame::parse_next_frame;
use crate::transport::TransportError;
use crate::transport::ethernet::io::{SendOutcome, send_frame};
use fips_core::transport::ethernet::Reads;
use std::os::unix::io::AsRawFd;
use std::sync::Arc;

/// A received frame: (payload, source_mac).
type Frame = (Vec<u8>, [u8; 6]);

/// A BPF descriptor and the thread that reads it.
pub struct AsyncPacketSocket {
    inner: Arc<PacketSocket>,
    /// `None` once shutdown has taken the receiver, which is what makes
    /// a reader thread parked on a full channel return at once.
    rx: tokio::sync::Mutex<Option<tokio::sync::mpsc::Receiver<Frame>>>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
}

impl AsyncPacketSocket {
    pub fn new(socket: PacketSocket) -> Result<Self, TransportError> {
        // Channel capacity: buffer up to 1024 frames to decouple
        // the blocking reader from the async consumer.
        let (tx, rx) = tokio::sync::mpsc::channel::<Frame>(1024);
        let inner = Arc::new(socket);
        let reader_socket = Arc::clone(&inner);

        let reader_thread = std::thread::Builder::new()
            .name("bpf-reader".into())
            .spawn(move || {
                let bpf_fd = reader_socket.as_raw_fd();
                let shutdown_fd = reader_socket.shutdown_read_fd();
                let bpf_buflen = reader_socket.bpf_buflen();
                let mut read_buf = vec![0u8; bpf_buflen];
                let mut parse_buf = vec![0u8; bpf_buflen];
                let mut parse_offset: usize = 0;
                let mut parse_len: usize = 0;
                // Consecutive failed reads, to bound a socket whose
                // interface went away underneath it.
                let mut reads = Reads::default();
                let nfds = bpf_fd.max(shutdown_fd) + 1;

                loop {
                    // Drain any buffered frames from the previous read
                    while let Some(result) =
                        parse_next_frame(&parse_buf, &mut parse_offset, parse_len, &mut read_buf)
                    {
                        match result {
                            Ok((n, mac)) => {
                                let data = read_buf[..n].to_vec();
                                // Not blocking_send: a send parked on a
                                // full channel must still notice shutdown,
                                // or Drop's join() never returns.
                                if matches!(
                                    send_frame(&tx, (data, mac), shutdown_fd),
                                    SendOutcome::Stop
                                ) {
                                    return;
                                }
                            }
                            Err(_) => break,
                        }
                    }

                    // Wait for BPF data or shutdown signal via select()
                    unsafe {
                        let mut read_fds: libc::fd_set = std::mem::zeroed();
                        libc::FD_ZERO(&mut read_fds);
                        libc::FD_SET(bpf_fd, &mut read_fds);
                        libc::FD_SET(shutdown_fd, &mut read_fds);

                        let ret = libc::select(
                            nfds,
                            &mut read_fds,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                        );
                        if ret < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                            break;
                        }
                        if libc::FD_ISSET(shutdown_fd, &read_fds) {
                            break; // shutdown signal
                        }
                    }

                    // BPF fd is readable
                    let ret = unsafe {
                        libc::read(
                            bpf_fd,
                            parse_buf.as_mut_ptr() as *mut libc::c_void,
                            bpf_buflen,
                        )
                    };
                    if ret <= 0 {
                        if ret < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::EBADF) {
                                break;
                            }
                            if err.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                        }
                        // Anything else — `ENXIO` is the one that matters,
                        // which is what BPF answers once the interface it
                        // was attached to is torn away — used to loop here
                        // forever. That mattered beyond the spin: the
                        // binder's detach check asks whether this thread is
                        // still running, so a thread that never returns
                        // reports a dead socket as a live one, and the
                        // transport sits `present` and deaf until the name
                        // or index happens to change too. Give up after a
                        // streak and let the return close the channel,
                        // which fails `recv_from`, which ends the tokio
                        // task the binder is actually watching.
                        //
                        // The pause that `Reads` answers with is not taken
                        // here: on a dead device the failures follow one
                        // another at once, and so does the end.
                        if reads.failed().wait.is_none() {
                            break;
                        }
                        parse_len = 0;
                        parse_offset = 0;
                        continue;
                    }
                    reads.came();
                    parse_len = ret as usize;
                    parse_offset = 0;
                }
            })
            .map_err(|e| TransportError::StartFailed(format!("reader thread: {}", e)))?;

        Ok(Self {
            inner,
            rx: tokio::sync::Mutex::new(Some(rx)),
            reader_thread: Some(reader_thread),
        })
    }

    pub async fn send_to(&self, data: &[u8], dest_mac: &[u8; 6]) -> Result<usize, TransportError> {
        let socket = Arc::clone(&self.inner);
        let data = data.to_vec();
        let dest = *dest_mac;
        tokio::task::spawn_blocking(move || {
            socket
                .send_to(&data, &dest)
                .map_err(crate::transport::send_error)
        })
        .await
        .map_err(|e| TransportError::SendFailed(format!("spawn_blocking: {}", e)))?
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, [u8; 6]), TransportError> {
        let mut guard = self.rx.lock().await;
        let Some(rx) = guard.as_mut() else {
            return Err(TransportError::RecvFailed("reader thread stopped".into()));
        };
        match rx.recv().await {
            Some((data, mac)) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, mac))
            }
            None => Err(TransportError::RecvFailed("reader thread stopped".into())),
        }
    }

    pub fn get_ref(&self) -> &PacketSocket {
        &self.inner
    }

    /// Signal the reader thread to stop.
    ///
    /// Drops the receiver where it can, which makes a send parked on a
    /// full channel fail immediately, then writes the shutdown pipe that
    /// the thread's `select()` and `send_frame` both watch. The receiver
    /// is unavailable while a `recv_from` holds the lock; `Drop` takes it
    /// unconditionally, so the pipe is what covers that window.
    pub fn shutdown(&self) {
        if let Ok(mut guard) = self.rx.try_lock() {
            guard.take();
        }
        self.inner.request_shutdown();
    }
}

impl Drop for AsyncPacketSocket {
    fn drop(&mut self) {
        // Drop the receiver before joining: a send parked on a full
        // channel then returns at once, with no polling and no latency
        // added to the steady-state path.
        self.rx.get_mut().take();
        self.inner.request_shutdown();
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
    }
}
