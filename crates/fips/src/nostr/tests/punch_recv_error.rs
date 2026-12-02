//! Tests that a punch attempt is not ended early by a receive error, such as
//! an ICMP port-unreachable reported on the traversal socket. FRC-1601
//! Section 6.2 forbids ending the attempt for want of an address to adopt
//! sooner than 10 s after it starts, and the socket can still receive.
//!
//! Windows reports a port-unreachable as `WSAECONNRESET` on the socket's next
//! `recv_from` unless `SIO_UDP_CONNRESET` is turned off. The traversal socket
//! turns it off, and the attempt also keeps listening through the error, so
//! each guards the attempt without the other. Linux reports it only on a
//! socket with `IP_RECVERR` set, so the Linux tests set that option to
//! produce the same receive error.
//!
//! Each attempt is the machine's punch attempt (`machine/punch/attempt.rs`)
//! run on a real socket as the pump runs it: its sends go out on the
//! socket, and what the socket receives, a receive error included, comes
//! back to it.
//!
//! - On every platform, an attempt whose only target is a closed port runs
//!   to its timeout on the socket as the machine's sockets are made.
//! - On Linux, the same attempt runs to its timeout when the
//!   port-unreachable is reported, and a peer's probe arriving after the
//!   reports is still adopted.
//! - On Windows, a port-unreachable does not fail a receive on the traversal
//!   socket at all.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::super::PunchHint;
use super::super::machine::punch::attempt::{Attempt, PunchOut};
#[cfg(target_os = "linux")]
use super::super::machine::punch::build_punch_packet;
use super::super::sockets::bind_on;
use super::super::traversal::now_ms;
use super::super::types::BootstrapError;
#[cfg(target_os = "linux")]
use super::super::types::PunchPacketKind;
use crate::time::HostInstant;

/// How long each attempt here is given before it may end.
const ATTEMPT: Duration = Duration::from_secs(2);

/// How early an attempt may end and still count as having run to its
/// timeout, for timer and scheduling slack.
const SLACK: Duration = Duration::from_millis(150);

/// A traversal socket on 127.0.0.1, made by the machine's sockets' own
/// `bind_on`, so the tests run on the socket production makes.
fn traversal_socket() -> std::net::UdpSocket {
    bind_on("127.0.0.1:0".parse().unwrap())
        .map_err(|(_, e)| e)
        .expect("bind a loopback traversal socket")
}

/// Send one punch probe for `session_id` from `from` to `to`.
#[cfg(target_os = "linux")]
fn send_probe(from: &std::net::UdpSocket, to: SocketAddr, session_id: &str) {
    let probe = build_punch_packet(PunchPacketKind::Probe, 0, session_id);
    from.send_to(&probe, to).expect("send a probe");
}

/// The machine's punch attempt for `session_id`, run on `socket` as the
/// pump runs it, with its deadlines on tokio's clock: the address it
/// adopts, or the timeout.
async fn run_punch_attempt(
    socket: &std::net::UdpSocket,
    session_id: &str,
    targets: &[SocketAddr],
    punch: PunchHint,
    timeout: Duration,
) -> Result<SocketAddr, BootstrapError> {
    let now = || HostInstant::from(tokio::time::Instant::now().into_std());
    let mut attempt = Attempt::new(
        session_id,
        targets.to_vec(),
        &punch,
        timeout,
        now(),
        now_ms(),
    )?;
    let udp = tokio::net::UdpSocket::from_std(socket.try_clone()?)?;
    let mut buf = [0u8; 2048];
    let mut out = attempt.timeout(now());
    loop {
        for step in std::mem::take(&mut out) {
            match step {
                PunchOut::Send { dst, bytes } => {
                    let _ = udp.send_to(&bytes, dst).await;
                }
                PunchOut::Adopt(remote) => return Ok(remote),
                PunchOut::TimedOut => {
                    return Err(BootstrapError::PunchTimeout(session_id.to_string()));
                }
            }
        }
        let Some(wake) = attempt.deadline() else {
            return Err(BootstrapError::PunchTimeout(session_id.to_string()));
        };
        let wake = tokio::time::Instant::from_std(wake.into());
        out = match tokio::time::timeout_at(wake, udp.recv_from(&mut buf)).await {
            Ok(Ok((len, src))) => attempt.datagram(src, &buf[..len], now()),
            Ok(Err(e)) => {
                attempt.recv_error(format!("{e:?}"));
                Vec::new()
            }
            Err(_) => attempt.timeout(now()),
        };
    }
}

/// A loopback address with no socket bound to it: bind one, note its
/// address, and close it.
fn closed_port() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind a loopback socket");
    socket.local_addr().expect("local address")
}

/// A punch hint that starts at once and probes every 20 ms for the whole
/// attempt.
fn hint() -> PunchHint {
    PunchHint {
        start_at_ms: 0,
        interval_ms: 20,
        duration_ms: ATTEMPT.as_millis() as u64,
    }
}

/// A traversal socket with `IP_RECVERR` set, so that an ICMP
/// port-unreachable answering one of its datagrams fails its next
/// `recv_from` with `ECONNREFUSED`, as `WSAECONNRESET` does on Windows.
#[cfg(target_os = "linux")]
fn reporting_socket() -> std::net::UdpSocket {
    use std::os::fd::AsRawFd;

    let socket = traversal_socket();
    let on: libc::c_int = 1;
    // SAFETY: the descriptor is open for the call, and the option value is a
    // live c_int of the stated size.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_RECVERR,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(
        rc,
        0,
        "setsockopt(IP_RECVERR): {}",
        std::io::Error::last_os_error()
    );
    socket
}

/// Run an attempt on `socket` whose only target is a closed port, and return
/// its result and how long it ran.
async fn attempt_against_a_closed_port(
    socket: &std::net::UdpSocket,
) -> (Result<SocketAddr, BootstrapError>, Duration) {
    let started = Instant::now();
    let result = run_punch_attempt(
        socket,
        "session-closed-port",
        &[closed_port()],
        hint(),
        ATTEMPT,
    )
    .await;
    (result, started.elapsed())
}

/// The deployed socket. On Linux this is the healthy path: no receive error
/// is reported, and the attempt runs to its timeout. On Windows a
/// port-unreachable from the closed target can fail a receive, which must not
/// end the attempt.
#[tokio::test]
async fn a_punch_attempt_runs_to_its_timeout_when_its_target_port_is_closed() {
    let socket = traversal_socket();
    let (result, elapsed) = attempt_against_a_closed_port(&socket).await;
    assert!(
        matches!(result, Err(BootstrapError::PunchTimeout(_))),
        "nothing answers, so the attempt should time out, got {result:?}"
    );
    assert!(
        elapsed + SLACK >= ATTEMPT,
        "the attempt ended after {elapsed:?}, before its {ATTEMPT:?} timeout"
    );
}

/// The same attempt with the receive error made visible on Linux: the
/// port-unreachable answering the first probe fails the next `recv_from`.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_reported_port_unreachable_does_not_end_the_punch_attempt_early() {
    let socket = reporting_socket();
    let (result, elapsed) = attempt_against_a_closed_port(&socket).await;
    assert!(
        elapsed + SLACK >= ATTEMPT,
        "a port-unreachable ended the attempt after {elapsed:?}, before its {ATTEMPT:?} \
         timeout, with {result:?}"
    );
    assert!(
        matches!(result, Err(BootstrapError::PunchTimeout(_))),
        "nothing answers, so the attempt should time out, got {result:?}"
    );
}

/// The attempt does not merely last after a receive error, it still listens:
/// with one closed target answering every probe with a reported
/// port-unreachable, a probe from the other, live target arriving 300 ms in
/// is adopted. The peer and the closed port are distinct ports on 127.0.0.1,
/// so the peer's source ranks as a planned target.
///
/// The closed port is the last target of each round on purpose. Linux keeps
/// one pending error per socket, and a send consumes it as a receive does,
/// so a probe sent after the one to the closed port would take the error
/// before the receive loop could see it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_peer_probe_after_a_reported_port_unreachable_is_still_adopted() {
    const SESSION: &str = "session-peer-after-error";

    let socket = reporting_socket();
    let local = socket.local_addr().expect("traversal socket address");
    let peer = traversal_socket();
    let peer_addr = peer.local_addr().expect("peer address");

    let sender = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        send_probe(&peer, local, SESSION);
        peer
    });

    let started = Instant::now();
    let result = run_punch_attempt(
        &socket,
        SESSION,
        &[peer_addr, closed_port()],
        hint(),
        ATTEMPT,
    )
    .await;
    let elapsed = started.elapsed();
    sender.await.expect("the peer's probe task");

    assert!(
        matches!(result, Ok(adopted) if adopted == peer_addr),
        "the peer's probe should be adopted after the port-unreachable reports, got {result:?} \
         after {elapsed:?}"
    );
}

/// The traversal socket on Windows: after a datagram to a closed port has
/// drawn an ICMP port-unreachable, the next receive returns the peer's
/// datagram rather than failing.
#[cfg(windows)]
#[tokio::test]
async fn a_port_unreachable_is_not_a_receive_error_on_the_traversal_socket_on_windows() {
    let socket = traversal_socket();
    let addr = socket.local_addr().expect("traversal socket address");
    let socket = tokio::net::UdpSocket::from_std(socket).expect("register the traversal socket");

    socket
        .send_to(b"nobody", closed_port())
        .await
        .expect("send to the closed port");
    // Let the port-unreachable arrive before the datagram that follows.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind the peer");
    peer.send_to(b"peer", addr).expect("peer send");

    let mut buf = [0u8; 16];
    let (len, from) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("nothing received")
        .unwrap_or_else(|err| panic!("the receive failed: {err}"));
    assert_eq!(&buf[..len], b"peer");
    assert_eq!(from, peer.local_addr().expect("peer address"));
}
