//! The accept pause, measured against the real failure: a listener with a
//! connection waiting, in a process that has no descriptor left to give it.
//!
//! The kernel's own `EMFILE` is the break, not a stand-in error, because the
//! defect is what tokio does with it: a waiting connection keeps the listener
//! readable, so an accept loop that retries at once calls accept again
//! immediately and fails the same way. Lowering the descriptor limit would
//! reach every other test in the process, so the test re-runs itself in a
//! child process of its own, as the UDP receive-loop tests do.
//!
//! Linux leaves the connection queued when accept fails for want of a
//! descriptor, so one waiting connection keeps the listener readable for the
//! whole shortage. macOS instead drops the connection it could not hand over,
//! so each failed accept uses up one waiting connection. The test therefore
//! queues more connections than a paused loop can use up during the shortage,
//! and connects one more once a descriptor is free: on either kernel a loop
//! with no pause runs through the queue at once and exceeds the attempt bound,
//! and a paused one finds a connection waiting when the shortage ends.
//!
//! The helper is tested once here. The native API's and the control socket's
//! accept loops are checked by reading to call it.

use super::*;
use std::cell::Cell;
use std::os::fd::AsRawFd;
use std::time::Instant;

/// The variable that tells a re-run of the test binary it is the child.
const CHILD: &str = "FIPS_TEST_ACCEPT_CHILD";

/// How long the child keeps the process out of descriptors.
const SHORTAGE: Duration = Duration::from_millis(2500);

/// How many connections wait on the listener when the shortage begins: more
/// than a paused loop uses up on a kernel that drops the connection a failed
/// accept could not hand over, and more than the attempt bound allows.
const WAITING: usize = 16;

/// How long the parent lets the child run.
const BOUND: Duration = Duration::from_secs(20);

/// Re-run this test binary on `test` alone, as the child, and require it to
/// pass. Returns `false` in the child, which then runs the test body.
fn run_in_child(test: &str) -> bool {
    if std::env::var(CHILD).is_ok_and(|name| name == test) {
        return false;
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads", "1"])
        .env(CHILD, test)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("re-run the test binary");
    let deadline = Instant::now() + BOUND;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("{test} did not finish within {BOUND:?} in its child process");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{test} failed in its child process:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
    // libtest exits 0 when the filter selects nothing.
    assert!(
        stdout.contains("1 passed"),
        "the child did not run {test}:\n{stdout}"
    );
    true
}

/// Open descriptors until the process has none left, returning them.
///
/// The soft limit is lowered first so this takes a few hundred opens rather
/// than as many as a raised limit allows.
fn exhaust() -> Vec<std::fs::File> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit for the call to fill in.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0,
        "getrlimit"
    );
    limit.rlim_cur = limit.rlim_cur.min(256);
    // SAFETY: `limit` is a valid rlimit, lowered from the current one.
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) },
        0,
        "setrlimit"
    );

    let mut held = Vec::new();
    loop {
        match std::fs::File::open("/dev/null") {
            Ok(file) => held.push(file),
            Err(error) if error.raw_os_error() == Some(libc::EMFILE) => return held,
            Err(error) => panic!("filling the descriptor table failed otherwise: {error}"),
        }
    }
}

#[test]
fn an_accept_out_of_descriptors_retries_at_the_pause_and_serves_once_one_frees() {
    const TEST: &str = "utils::accept::tests::an_accept_out_of_descriptors_retries_at_the_pause_and_serves_once_one_frees";
    if run_in_child(TEST) {
        return;
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("accept.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let clients: Vec<_> = (0..WAITING)
            .map(|_| std::os::unix::net::UnixStream::connect(&path).unwrap())
            .collect();
        let filler = exhaust();

        let attempts = Cell::new(0usize);
        let emfile = Cell::new(0usize);
        let started = Instant::now();
        let (listener, emfile_ref) = (&listener, &emfile);
        let accepted = next("test", || {
            attempts.set(attempts.get() + 1);
            async move {
                let result = listener.accept().await;
                if let Err(error) = &result
                    && error.raw_os_error() == Some(libc::EMFILE)
                {
                    emfile_ref.set(emfile_ref.get() + 1);
                }
                result
            }
        });
        let relief = async {
            tokio::time::sleep(SHORTAGE).await;
            drop(filler);
            std::os::unix::net::UnixStream::connect(&path).unwrap()
        };
        let ((stream, _addr), late) = tokio::join!(accepted, relief);

        assert!(
            emfile.get() >= 1,
            "accept never met EMFILE, so the shortage was not reached"
        );
        // One attempt at the start, one per pause the shortage lasts, and the
        // one that succeeds, with one to spare for a slow runner. A loop with
        // no pause makes thousands where the connection stays queued, and one
        // per waiting connection where it is dropped.
        let most = 1 + (SHORTAGE.as_millis() / ACCEPT_PAUSE.as_millis()) as usize + 2;
        assert!(WAITING > most);
        assert!(
            attempts.get() <= most,
            "{} accept attempts in {:?} of shortage, more than {most}",
            attempts.get(),
            SHORTAGE
        );
        assert!(
            started.elapsed() >= SHORTAGE,
            "the connection was accepted before a descriptor came free"
        );
        assert!(stream.as_raw_fd() >= 0);
        drop((clients, late));
    });
}

#[test]
fn an_error_of_the_one_connection_is_retried_at_once_and_any_other_waits() {
    assert!(!pauses(&Error::from(ErrorKind::ConnectionAborted)));
    assert!(!pauses(&Error::from(ErrorKind::ConnectionReset)));
    assert!(pauses(&Error::from_raw_os_error(libc::EMFILE)));
    assert!(pauses(&Error::from_raw_os_error(libc::ENFILE)));
    assert!(pauses(&Error::from_raw_os_error(libc::ENOBUFS)));
}
