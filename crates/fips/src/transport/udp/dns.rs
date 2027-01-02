//! Hostname resolution for the UDP transport, kept off the caller's task.
//!
//! Every caller of the UDP send and resolve paths runs on the node's receive
//! loop, so a lookup awaited inline stalls the whole node for as long as the
//! system resolver takes. Here a lookup runs in a spawned task. The caller
//! waits for it only when it is the caller that started it, and then for at
//! most `COLD_WAIT`. A datagram sent while a lookup for a name with no
//! usable address is still running is held, and the lookup task sends it when
//! the address arrives. A datagram sent to an expired address while its
//! refresh runs goes to that address at once and leaves a copy, which the
//! refresh sends on only if the address has changed.
//!
//! When a name is looked up, how long its address is used, and what is held and
//! sent on are decided in `fips_core::transport::udp::names`. This file is the
//! lookup task, the wait for it, the lock, the sends, and the counters and log
//! lines of those.

use super::UdpStats;
use super::io::AsyncUdpSocket;
use crate::time::TimerInstant;
use crate::transport::TransportError;
use fips_core::transport::TransportAddr;
use fips_core::transport::udp::names::{Asked, COLD_WAIT, Found, Hold, Names, Settled, Target};
use std::future::Future;
use std::net::SocketAddr;
#[cfg(test)]
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use tracing::{debug, trace, warn};

/// Where a lookup task sends the datagrams held on it: a clone of the
/// transport's socket and the counters the transport's own sends update.
pub(super) struct Sink {
    socket: AsyncUdpSocket,
    stats: Arc<UdpStats>,
}

impl Sink {
    /// Wrap a clone of the transport's socket and its counters.
    pub(super) fn new(socket: AsyncUdpSocket, stats: Arc<UdpStats>) -> Self {
        Self { socket, stats }
    }
}

/// A stand-in for the system resolver, so tests can drive a real transport
/// through a lookup that hangs, fails or answers on cue.
#[cfg(test)]
pub(crate) type TestResolver = Arc<
    dyn Fn(
            TransportAddr,
        ) -> Pin<Box<dyn Future<Output = Result<SocketAddr, TransportError>> + Send>>
        + Send
        + Sync,
>;

/// One transport's resolution cache and its lookups in flight.
#[derive(Default)]
pub(super) struct DnsState {
    /// What is known of each name, and the lookups that run with what they hold.
    pub(super) names: Names<TimerInstant, Sink>,
    /// Used in place of the system resolver when set.
    #[cfg(test)]
    pub(super) test_resolver: Option<TestResolver>,
}

/// What resolving a hostname gave.
pub(super) type Resolve = Found<TransportError>;

/// Clears a name's in-flight record when its lookup task ends without
/// clearing it itself.
///
/// The task disarms it under the lock when it takes the record. A panic, a
/// runtime shutdown or a task that is never polled drops it armed instead,
/// and without it the name would stay marked in flight for the life of the
/// transport.
struct Guard {
    state: Arc<StdMutex<DnsState>>,
    key: TransportAddr,
    armed: bool,
}

impl Drop for Guard {
    /// Remove the record, and with it any held datagrams and the sink.
    fn drop(&mut self) {
        if self.armed {
            lock(&self.state).names.lost(&self.key);
        }
    }
}

/// Lock the state, carrying on through a poisoned lock as the cache always
/// has: no code path leaves the maps half-updated across a panic.
pub(super) fn lock(state: &StdMutex<DnsState>) -> MutexGuard<'_, DnsState> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

/// The error for a send whose name has no address yet.
pub(super) fn pending_error(addr: &TransportAddr) -> TransportError {
    TransportError::SendFailed(format!("DNS resolution of {addr} still pending"))
}

/// The error for a send whose name failed to resolve.
pub(super) fn failed_error(addr: &TransportAddr) -> TransportError {
    TransportError::SendFailed(format!("DNS resolution of {addr} failed"))
}

/// What a send to `addr` does with the `target` decided for its datagram: the
/// address to send to, `None` when it is held, or the error.
pub(super) fn outcome(
    target: Target,
    addr: &TransportAddr,
) -> Result<Option<SocketAddr>, TransportError> {
    match target {
        Target::To(to) => Ok(Some(to)),
        Target::Held => Ok(None),
        Target::Pending => Err(pending_error(addr)),
        Target::Failed => Err(failed_error(addr)),
    }
}

/// Resolve a hostname at `now` without waiting on DNS for longer than
/// `COLD_WAIT`.
///
/// A fresh entry answers at once. Otherwise, if a lookup for the name is
/// already running, the answer is the stale address or `Pending`, without
/// waiting. If none is running, this starts one through `resolver` and waits
/// for it for at most `COLD_WAIT`: an address in time is returned; a
/// failure in time gives the stale address if there is one and the error if
/// not; and if the wait runs out the lookup carries on detached, and the
/// answer is the stale address marked `Stale`, or `Pending`.
pub(super) async fn resolve_with<F, Fut>(
    state: &Arc<StdMutex<DnsState>>,
    addr: &TransportAddr,
    now: TimerInstant,
    resolver: F,
) -> Resolve
where
    F: FnOnce(TransportAddr) -> Fut + Send + 'static,
    Fut: Future<Output = Result<SocketAddr, TransportError>> + Send + 'static,
{
    // The guard is built under the lock, and the lock is released before the
    // spawn: a guard dropped inside `spawn` on a runtime that is shutting
    // down then locks a free mutex instead of deadlocking on this thread.
    let (stale, guard) = {
        let mut st = lock(state);
        let stale = match st.names.ask(now, addr) {
            Asked::Known(resolved) => return Resolve::Addr(resolved),
            Asked::Running { stale } => return Resolve::after(stale, None),
            Asked::LookUp { stale } => stale,
        };
        let guard = Guard {
            state: state.clone(),
            key: addr.clone(),
            armed: true,
        };
        (stale, guard)
    };

    let key = addr.clone();
    let mut handle = tokio::spawn(async move {
        let mut guard = guard;
        // Called here, inside the task, so a panic in the resolver becomes
        // this task's `JoinError` and never poisons the lock.
        let result = resolver(key.clone()).await;
        // The store, the record's removal and the take of its datagrams share
        // one lock hold, so a concurrent `hold` either finds the record and
        // its datagram is taken here, or finds the outcome.
        let settled = {
            let mut st = lock(&guard.state);
            let found = result.as_ref().ok().copied();
            let settled = st.names.answered(TimerInstant::now(), &key, found);
            guard.armed = false;
            settled
        };
        flush(&key, &result, settled).await;
        result
    });

    let answer = match tokio::time::timeout(COLD_WAIT, &mut handle).await {
        Ok(Ok(result)) => Some(result),
        // The resolver panicked, or the runtime is shutting down.
        Ok(Err(_)) => Some(Err(failed_error(addr))),
        // Dropping the handle detaches the lookup without cancelling it.
        Err(_) => None,
    };
    Resolve::after(stale, answer)
}

/// Send, or count as dropped, the datagrams held on a finished lookup.
///
/// `settled` says which of them go to the new address, and how many were never
/// sent and count as send errors now.
async fn flush(
    key: &TransportAddr,
    result: &Result<SocketAddr, TransportError>,
    settled: Settled<Sink>,
) {
    let Some(sink) = settled.by else {
        return;
    };
    match result {
        Ok(resolved) => {
            for bytes in settled.send {
                match sink.socket.send_to(&bytes, resolved).await {
                    Ok(sent) => {
                        sink.stats.record_send(sent);
                        trace!(
                            addr = %key,
                            remote_addr = %resolved,
                            bytes = sent,
                            "UDP packet sent after DNS lookup"
                        );
                    }
                    Err(e) => {
                        sink.stats.record_send_error();
                        debug!(
                            addr = %key,
                            remote_addr = %resolved,
                            error = %e,
                            "UDP send after DNS lookup failed"
                        );
                    }
                }
            }
        }
        Err(e) => {
            let dropped = settled.dropped;
            for _ in 0..dropped {
                sink.stats.record_send_error();
            }
            if dropped > 0 {
                warn!(
                    addr = %key,
                    dropped,
                    error = %e,
                    "DNS lookup failed; dropped the datagrams waiting on it"
                );
            }
        }
    }
}

/// Hold `data` for the lookup running for `addr`, judging freshness at `now`.
///
/// `sent_to` is `None` for a datagram not yet sent anywhere and `Some(stale)`
/// for the copy of one that goes to the stale address.
pub(super) fn hold(
    state: &StdMutex<DnsState>,
    addr: &TransportAddr,
    now: TimerInstant,
    data: &[u8],
    sink: Sink,
    sent_to: Option<SocketAddr>,
) -> Hold {
    lock(state).names.hold(now, addr, data, sink, sent_to)
}

/// Discard every held datagram and sink, so nothing is sent after the
/// transport stops. The in-flight records stay until their lookups end.
pub(super) fn drop_held(state: &StdMutex<DnsState>) {
    lock(state).names.stop();
}

#[cfg(test)]
impl super::UdpTransport {
    /// Resolve every hostname through `r` instead of the system resolver.
    pub(crate) fn hook_resolver(&self, r: TestResolver) {
        lock(&self.dns_cache).test_resolver = Some(r);
    }
}

#[cfg(test)]
#[path = "tests/dns.rs"]
mod tests;
