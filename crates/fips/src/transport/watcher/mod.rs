//! Kernel link-event sources.
//!
//! A watcher that resolves when the kernel reports that something about the
//! host's network links changed. Callers use it to react to interface state in
//! sub-second time instead of polling for it.
//!
//! | Platform | Source |
//! | -------- | ------ |
//! | Linux, Android | netlink `RTNLGRP_LINK` (`RTM_NEWLINK` / `RTM_DELLINK`) |
//! | macOS, FreeBSD | `PF_ROUTE` socket, `RTM_IFINFO` |
//! | Fallback | none — the watcher never fires, and callers poll |
//!
//! The messages themselves are deliberately **not parsed**. An event is a hint
//! to re-run whatever question the caller actually cares about, which is
//! cheap and authoritative; decoding `nlmsghdr`/`ifinfomsg` payloads to reach
//! the same answer would add a parser whose bugs would become the caller's
//! bugs. Any event on the socket wakes the caller, which then asks its own
//! question directly.
//!
//! Construction is best-effort, and that is the contract: a kernel or sandbox
//! that refuses the socket yields a watcher that never fires. `changed()` then
//! parks forever, which is what makes it safe to `select!` against a poll
//! ticker — the ticker simply always wins, and the caller degrades to polling
//! without a special case.
//!
//! Callers that need *different* events should ask for them with
//! [`LinkWatcher::with_groups`] rather than open a second socket beside this one:
//! [`LinkWatcher::new`] hears of link state only on Linux, so a route change with
//! both interfaces up produces no event there.

#[cfg(any(target_os = "linux", target_os = "android"))]
mod netlink;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod pf_route;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use netlink::groups;
#[cfg(any(target_os = "linux", target_os = "android"))]
use netlink::{PRESENCE, open};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use pf_route::{PRESENCE, open};

use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tracing::{debug, warn};

/// Consecutive receive errors before the event source is abandoned for the
/// caller's poll.
const ERROR_GIVE_UP: u32 = 5;

/// An owned link-event socket. Closes its descriptor on drop.
struct LinkEventSocket {
    fd: RawFd,
}

impl AsRawFd for LinkEventSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for LinkEventSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl LinkEventSocket {
    fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

/// A source of "something about the links changed" wake-ups.
pub struct LinkWatcher {
    /// `None` when no event source could be opened — the caller's poll is then
    /// the whole mechanism, which is exactly the documented fallback.
    inner: Option<AsyncFd<LinkEventSocket>>,
    /// Consecutive receive errors. Reset by any successful read.
    errors: AtomicU32,
    /// Set once the source has been abandoned for good.
    ///
    /// Abandonment has to outlive the future that decided it. `changed()` is
    /// called fresh on every pass of the caller's `select!` and dropped
    /// whenever the poll ticker wins, so a `pending()` inside that future
    /// parks nothing beyond the current pass — without this flag the next pass
    /// re-reads the dead socket, re-counts the error, and re-logs the
    /// give-up warning, once per wake-up, forever.
    given_up: AtomicBool,
}

impl Default for LinkWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl LinkWatcher {
    /// Open a watcher for interface presence.
    ///
    /// Subscribes to link events only, which is what a caller asking "is this
    /// interface here?" needs.
    pub fn new() -> Self {
        Self::with_groups(PRESENCE)
    }

    /// Open a watcher over an explicit set of netlink multicast groups.
    ///
    /// Only meaningful on Linux, where the group mask decides what the kernel
    /// sends; elsewhere `PF_ROUTE` delivers everything regardless and the mask
    /// is ignored. See [`groups`] for the values, and `groups::EGRESS_PATH`
    /// for the set that covers a change of egress path rather than of
    /// interface presence.
    pub fn with_groups(groups: u32) -> Self {
        let inner = match open(groups) {
            // SAFETY: `LinkEventSocket` owns its descriptor and closes it only
            // on drop, and its private `fd` is never reassigned, so the
            // descriptor stays open and unchanged for the life of the `AsyncFd`.
            Ok(socket) => match unsafe { AsyncFd::register(socket) } {
                Ok(afd) => Some(afd),
                Err(e) => {
                    debug!(error = %e, "Link event socket not registrable; polling instead");
                    None
                }
            },
            Err(e) => {
                debug!(error = %e, "No link event source available; polling instead");
                None
            }
        };
        Self {
            inner,
            errors: AtomicU32::new(0),
            given_up: AtomicBool::new(false),
        }
    }

    /// The netlink multicast groups this watcher is actually subscribed to, as
    /// the kernel reports them.
    ///
    /// `None` when there is no live source, and on every platform whose backend
    /// is `PF_ROUTE`, which has no group selection to report.
    ///
    /// This exists to be asserted on. A bind with the wrong group mask succeeds
    /// exactly like a bind with the right one and then silently never delivers
    /// what the caller subscribed for, so nothing short of reading the
    /// subscription back can tell the two apart without provoking a real
    /// kernel event — which needs privileges CI does not have.
    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    pub(crate) fn subscribed_groups(&self) -> Option<u32> {
        self.inner.as_ref()?.get_ref().bound_groups()
    }

    /// Whether an event source is actually backing this watcher.
    pub fn is_event_driven(&self) -> bool {
        self.inner.is_some()
    }

    /// Resolve when the kernel reports a link change.
    ///
    /// Never resolves when no event source is available, which makes it safe
    /// to `select!` against the poll ticker: the ticker simply always wins.
    pub async fn changed(&self) {
        let Some(afd) = &self.inner else {
            std::future::pending::<()>().await;
            unreachable!("pending never resolves")
        };

        // Already abandoned on an earlier pass. Park without touching the
        // socket, so giving up costs one syscall in total rather than one per
        // caller wake-up for the life of the process.
        if self.given_up.load(Ordering::Relaxed) {
            std::future::pending::<()>().await;
            unreachable!("pending never resolves")
        }

        loop {
            let Ok(mut guard) = afd.readable().await else {
                // The registration died. Stop firing rather than spinning; the
                // caller's poll continues to cover presence.
                std::future::pending::<()>().await;
                unreachable!("pending never resolves")
            };

            // Drain to WouldBlock so a burst of link messages is one wake-up
            // and the socket buffer does not fill behind us.
            let mut buf = [0u8; 4096];
            let mut saw_event = false;
            let mut failure = None;
            loop {
                match guard.try_io(|inner| inner.get_ref().recv(&mut buf)) {
                    Ok(Ok(n)) if n > 0 => saw_event = true,
                    // A zero-length read. Readiness is *not* cleared by
                    // `try_io` here — it clears only on `WouldBlock` — so
                    // breaking out plainly would leave `readable()` instantly
                    // ready with nothing to read, and this loop would spin
                    // without ever returning `Pending`. That starves the
                    // caller's `select!` of its poll ticker entirely, which
                    // takes presence detection down with it. Clear it by hand
                    // and treat it as a fault, so the give-up path applies.
                    Ok(Ok(_)) => {
                        guard.clear_ready();
                        failure = Some(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
                        break;
                    }
                    // A genuine socket error. Distinct from WouldBlock, and
                    // the distinction is the whole point: `try_io` clears
                    // readiness only on WouldBlock, so breaking out of a real
                    // error leaves `readable()` instantly ready, `recv`
                    // failing again, and the loop spinning a core flat with
                    // nothing logged. Clear it by hand and back off.
                    Ok(Err(e)) => {
                        guard.clear_ready();
                        failure = Some(e);
                        break;
                    }
                    // WouldBlock — readiness is cleared, drain complete.
                    Err(_) => break,
                }
            }

            if saw_event {
                self.errors.store(0, Ordering::Relaxed);
                return;
            }

            if let Some(e) = failure {
                let errors = self.errors.fetch_add(1, Ordering::Relaxed) + 1;
                if errors == 1 {
                    // ENOBUFS is the realistic one: a burst of link events
                    // overflowed the socket buffer, so the kernel dropped some.
                    // Losing events is survivable — the caller polls — but the
                    // spin is not, and neither is doing it silently.
                    warn!(error = %e, "Link event source read failed");
                }
                if errors >= ERROR_GIVE_UP {
                    self.given_up.store(true, Ordering::Relaxed);
                    warn!(
                        errors,
                        "Link event source is not recoverable; falling back to \
                         polling for interface presence"
                    );
                    std::future::pending::<()>().await;
                    unreachable!("pending never resolves")
                }
                tokio::time::sleep(Duration::from_millis(100) * errors).await;
            }
        }
    }
}

#[cfg(test)]
mod tests;
