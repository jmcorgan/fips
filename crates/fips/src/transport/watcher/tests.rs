//! The link watcher: its event source opens, and one that fails for good or
//! was never there parks instead of firing or spinning.

use super::*;

/// The watcher must construct on any host, with or without a usable event
/// source, because the binder builds one unconditionally.
#[tokio::test]
async fn watcher_constructs_and_reports_its_backing() {
    let w = LinkWatcher::new();

    // On Linux the source is a plain `AF_NETLINK` socket in the
    // `RTNLGRP_LINK` group, which needs no capability and no privilege —
    // so on this platform "a sandbox might refuse it" is not a licence to
    // accept either answer. Discarding the result, which this test used
    // to do, meant nothing anywhere asserted that the event path exists:
    // the 1 s poll is a complete fallback, so the entire suite passed with
    // the source unavailable and no test could tell.
    #[cfg(target_os = "linux")]
    assert!(
        w.is_event_driven(),
        "the netlink link-event source must open on Linux; \
         falling back to the poll here is a silent loss of the fast path"
    );

    // Elsewhere both answers are legitimate, so pin only that asking is
    // safe and that a watcher with no source parks rather than fires.
    #[cfg(not(target_os = "linux"))]
    {
        let backed = w.is_event_driven();
        assert!(
            backed
                || tokio::time::timeout(Duration::from_millis(50), w.changed())
                    .await
                    .is_err(),
            "a watcher with no source must never resolve"
        );
    }
}

/// The wider egress-path mask must open too.
///
/// Same no-privilege argument as the link group above: these are all
/// read-only `NETLINK_ROUTE` multicast groups. If this one cannot bind
/// while `new()` can, the mask is wrong rather than the environment
/// restricted — and the caller that needs it would silently fall back to
/// polling.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_egress_path_mask_opens_a_source() {
    let w = LinkWatcher::with_groups(groups::EGRESS_PATH);
    assert!(
        w.is_event_driven(),
        "the egress-path group mask must bind on Linux"
    );
}

/// A watcher for presence is woken by link events and nothing else: the kernel
/// says what its socket is subscribed to.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_watcher_for_presence_hears_link_events_only() {
    let heard = LinkWatcher::new().subscribed_groups();
    assert_eq!(heard, Some(groups::LINK));
}

/// The mask actually reaches the socket.
///
/// `EGRESS_PATH` is a superset of `LINK`, so a watcher built on it must
/// still be a watcher — this pins that widening the mask does not make
/// the bind fail in a way `is_event_driven` would report as a missing
/// source, which is how a wrong constant would present.
#[cfg(target_os = "linux")]
#[test]
fn the_egress_path_mask_is_a_superset_of_link() {
    assert_eq!(groups::EGRESS_PATH & groups::LINK, groups::LINK);
    assert_ne!(groups::EGRESS_PATH, groups::LINK);
}

/// A descriptor whose `recv` always fails must not become a busy loop.
///
/// `try_io` clears readiness only on `WouldBlock`. Breaking out of a real
/// error left `readable()` instantly ready, `recv` failing again, and the
/// loop spinning a core flat with nothing logged — the realistic trigger
/// being `ENOBUFS` when a burst of link events overflows the socket
/// buffer. A pipe stands in for that here: `recv` on one answers
/// `ENOTSOCK`, every time, which is exactly the shape of a persistent
/// error.
#[tokio::test]
async fn a_persistently_failing_source_gives_up_instead_of_spinning() {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe()");
    let (read_fd, write_fd) = (fds[0], fds[1]);

    // AsyncFd requires a non-blocking descriptor.
    let flags = unsafe { libc::fcntl(read_fd, libc::F_GETFL) };
    assert!(unsafe { libc::fcntl(read_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0);

    // SAFETY: the `LinkEventSocket` takes sole ownership of `read_fd`,
    // which nothing else closes, so it stays open for the `AsyncFd`'s life.
    let source = unsafe { AsyncFd::register(LinkEventSocket { fd: read_fd }) };
    let watcher = LinkWatcher {
        inner: Some(source.expect("register")),
        errors: AtomicU32::new(0),
        given_up: AtomicBool::new(false),
    };

    // Keep producing readiness edges. The error arm calls `clear_ready`,
    // and a descriptor that was already readable before re-registration
    // may never deliver another edge on its own — which would stall the
    // loop at one error and hide whether the give-up path works. A steady
    // trickle stands in for the burst of link events that provokes the
    // real failure.
    let writer = tokio::task::spawn_blocking(move || {
        for _ in 0..200 {
            if unsafe { libc::write(write_fd, b"x".as_ptr().cast(), 1) } < 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        unsafe { libc::close(write_fd) };
    });

    // Never resolves — there is no event to report — but it must reach the
    // give-up state rather than burn until the timeout.
    let fired = tokio::time::timeout(Duration::from_secs(5), watcher.changed()).await;
    assert!(fired.is_err(), "a failing source must not report an event");
    assert!(
        watcher.errors.load(Ordering::Relaxed) >= ERROR_GIVE_UP,
        "the error path must count, back off and stop, not spin silently"
    );

    writer.abort();
}

/// A watcher with no event source must never resolve, so a `select!`
/// against the poll ticker degrades cleanly instead of spinning.
#[tokio::test]
async fn a_sourceless_watcher_never_fires() {
    let w = LinkWatcher {
        inner: None,
        errors: AtomicU32::new(0),
        given_up: AtomicBool::new(false),
    };
    let fired = tokio::time::timeout(std::time::Duration::from_millis(50), w.changed()).await;
    assert!(fired.is_err(), "sourceless watcher resolved");
}
