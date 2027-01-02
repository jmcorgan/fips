//! Hostname resolution for the UDP transport, kept off the caller's task.
//!
//! Every caller of the UDP send and resolve paths runs on the node's receive
//! loop, so a lookup awaited inline stalls the whole node for as long as the
//! system resolver takes. Here a lookup runs in a spawned task. The caller
//! waits for it only when it is the caller that started it, and then for at
//! most `DNS_COLD_WAIT`. A datagram sent while a lookup for a name with no
//! usable address is still running is held, and the lookup task sends it when
//! the address arrives. A datagram sent to an expired address while its
//! refresh runs goes to that address at once and leaves a copy, which the
//! refresh sends on only if the address has changed.

use super::io::AsyncUdpSocket;
use super::{DNS_CACHE_MAX_ENTRIES, UdpStats, cache_lookup, cache_store};
use crate::transport::TransportError;
use fips_core::transport::TransportAddr;
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
#[cfg(test)]
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::{Duration, Instant};
use tracing::{debug, trace, warn};

/// How long a caller that starts a lookup waits for it before carrying on.
///
/// A typical recursive lookup finishes well inside it, so first contact with
/// a healthy resolver behaves as an inline lookup would, and a resolver that
/// fails fast still fails the send at once. Smaller, and more first sends are
/// held until the lookup completes; nothing is lost. Larger, and the receive
/// loop stalls for that long once per lookup or refresh started.
pub(super) const DNS_COLD_WAIT: Duration = Duration::from_millis(250);

/// How long an expired entry still serves as its name's address.
///
/// It outlasts an ordinary resolver outage. Past it the name counts as
/// unknown again.
pub(super) const DNS_CACHE_STALE_LIMIT: Duration = Duration::from_secs(3600);

/// The most datagrams held for one name while its lookup runs.
///
/// A dial needs one; the rest cover a link frame or two sent to the same name
/// meanwhile. Beyond it a send is refused, as a full send buffer would refuse
/// it.
pub(super) const DNS_HOLD_MAX: usize = 4;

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

/// A lookup in flight for one name, and the datagrams waiting on it.
///
/// Each held datagram carries the address it has already been sent to: `None`
/// for one not yet sent anywhere, `Some(stale)` for the copy of one sent to
/// the stale address while the refresh runs.
#[derive(Default)]
pub(super) struct Pending {
    held: Vec<(Vec<u8>, Option<SocketAddr>)>,
    sink: Option<Sink>,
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
    /// Each name's last address and when it was stored.
    pub(super) entries: HashMap<TransportAddr, (SocketAddr, Instant)>,
    /// One record per name whose lookup is running. The record's presence is
    /// the in-flight marker.
    inflight: HashMap<TransportAddr, Pending>,
    /// Used in place of the system resolver when set.
    #[cfg(test)]
    pub(super) test_resolver: Option<TestResolver>,
}

/// What resolving a hostname gave.
#[derive(Debug)]
pub(super) enum Resolve {
    /// A current address.
    Addr(SocketAddr),
    /// The stale address, with its refresh still running.
    Stale(SocketAddr),
    /// No usable address yet; a lookup is running.
    Pending,
    /// The lookup failed and there is no stale address to fall back on.
    Failed(TransportError),
}

/// What `hold` did with a datagram.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Hold {
    /// The lookup finished in the meantime; send to this address directly.
    Resolved(SocketAddr),
    /// Held; the lookup task sends it.
    Held,
    /// The same bytes are already held, so nothing changed.
    Duplicate,
    /// The name already has `DNS_HOLD_MAX` datagrams held.
    Full,
    /// The lookup failed in the meantime.
    Gone,
}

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
            lock(&self.state).inflight.remove(&self.key);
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

/// An entry for `key` at `now`, fresh or expired, that is still inside
/// `DNS_CACHE_STALE_LIMIT`.
fn cache_stale(
    entries: &HashMap<TransportAddr, (SocketAddr, Instant)>,
    key: &TransportAddr,
    now: Instant,
) -> Option<SocketAddr> {
    entries
        .get(key)
        .filter(|(_, cached_at)| now.duration_since(*cached_at) < DNS_CACHE_STALE_LIMIT)
        .map(|(resolved, _)| *resolved)
}

/// Resolve a hostname at `now` without waiting on DNS for longer than
/// `DNS_COLD_WAIT`.
///
/// A fresh entry answers at once. Otherwise, if a lookup for the name is
/// already running, the answer is the stale address or `Pending`, without
/// waiting. If none is running, this starts one through `resolver` and waits
/// for it for at most `DNS_COLD_WAIT`: an address in time is returned; a
/// failure in time gives the stale address if there is one and the error if
/// not; and if the wait runs out the lookup carries on detached, and the
/// answer is the stale address marked `Stale`, or `Pending`.
pub(super) async fn resolve_with<F, Fut>(
    state: &Arc<StdMutex<DnsState>>,
    addr: &TransportAddr,
    now: Instant,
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
        if let Some(resolved) = cache_lookup(&st.entries, addr, now) {
            return Resolve::Addr(resolved);
        }
        let stale = cache_stale(&st.entries, addr, now);
        if st.inflight.contains_key(addr) {
            return match stale {
                Some(stale) => Resolve::Stale(stale),
                None => Resolve::Pending,
            };
        }
        st.inflight.insert(addr.clone(), Pending::default());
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
        let taken = {
            let mut st = lock(&guard.state);
            if let Ok(resolved) = &result {
                cache_store(
                    &mut st.entries,
                    key.clone(),
                    *resolved,
                    Instant::now(),
                    DNS_CACHE_MAX_ENTRIES,
                );
            }
            guard.armed = false;
            st.inflight.remove(&key)
        };
        if let Some(pending) = taken {
            flush(&key, &result, pending).await;
        }
        result
    });

    match tokio::time::timeout(DNS_COLD_WAIT, &mut handle).await {
        Ok(Ok(Ok(resolved))) => Resolve::Addr(resolved),
        Ok(Ok(Err(e))) => match stale {
            Some(stale) => Resolve::Addr(stale),
            None => Resolve::Failed(e),
        },
        Ok(Err(_)) => match stale {
            Some(stale) => Resolve::Addr(stale),
            None => Resolve::Failed(failed_error(addr)),
        },
        // Dropping the handle detaches the lookup without cancelling it.
        Err(_) => match stale {
            Some(stale) => Resolve::Stale(stale),
            None => Resolve::Pending,
        },
    }
}

/// Send, or count as dropped, the datagrams held on a finished lookup.
///
/// On success every held datagram goes to the new address, except a copy
/// already sent to that same address. On failure each datagram never sent is
/// counted as a send error; a copy is dropped uncounted, because it went to
/// the stale address the entry keeps.
async fn flush(key: &TransportAddr, result: &Result<SocketAddr, TransportError>, pending: Pending) {
    let Some(sink) = pending.sink else {
        return;
    };
    match result {
        Ok(resolved) => {
            for (bytes, sent_to) in pending.held {
                if sent_to == Some(*resolved) {
                    continue;
                }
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
            let dropped = pending.held.iter().filter(|(_, s)| s.is_none()).count();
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
/// for the copy of one already sent to the stale address. A repeat of bytes
/// already held is refused as `Duplicate` before the cap is checked, so a
/// handshake resend during a lookup is not counted as sent.
pub(super) fn hold(
    state: &StdMutex<DnsState>,
    addr: &TransportAddr,
    now: Instant,
    data: &[u8],
    sink: Sink,
    sent_to: Option<SocketAddr>,
) -> Hold {
    let mut st = lock(state);
    if let Some(resolved) = cache_lookup(&st.entries, addr, now) {
        return Hold::Resolved(resolved);
    }
    let Some(pending) = st.inflight.get_mut(addr) else {
        return Hold::Gone;
    };
    if pending
        .held
        .iter()
        .any(|(bytes, _)| bytes.as_slice() == data)
    {
        return Hold::Duplicate;
    }
    if pending.held.len() >= DNS_HOLD_MAX {
        return Hold::Full;
    }
    pending.held.push((data.to_vec(), sent_to));
    if pending.sink.is_none() {
        pending.sink = Some(sink);
    }
    Hold::Held
}

/// Pick the address for a send whose name has a stale entry with its refresh
/// running, leaving a copy for the refresh to send on if the address changes.
///
/// The send goes to the stale address unless the refresh finished in the
/// meantime. A repeat of bytes already held is refused with the pending
/// error, so a handshake resend during the refresh is not counted as sent.
pub(super) fn hold_stale(
    state: &StdMutex<DnsState>,
    addr: &TransportAddr,
    now: Instant,
    data: &[u8],
    sink: Sink,
    stale: SocketAddr,
) -> Result<SocketAddr, TransportError> {
    match hold(state, addr, now, data, sink, Some(stale)) {
        Hold::Resolved(resolved) => Ok(resolved),
        Hold::Held | Hold::Full | Hold::Gone => Ok(stale),
        Hold::Duplicate => Err(pending_error(addr)),
    }
}

/// Discard every held datagram and sink, so nothing is sent after the
/// transport stops. The in-flight records stay until their lookups end.
pub(super) fn drop_held(state: &StdMutex<DnsState>) {
    let mut st = lock(state);
    for pending in st.inflight.values_mut() {
        pending.held.clear();
        pending.sink = None;
    }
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
