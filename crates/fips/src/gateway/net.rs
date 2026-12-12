//! Network setup for the gateway.
//!
//! Manages proxy NDP entries and routes for the virtual IP range.
//! Checks the IPv6 forwarding and proxy NDP prerequisites.

use super::nat::{RetryLog, RetryReport};
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

/// Check if IPv6 forwarding is enabled.
///
/// The gateway is completely non-functional without forwarding — packets
/// cannot traverse the NAT pipeline. Exits the process on failure.
pub fn check_ipv6_forwarding() {
    match std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding") {
        Ok(val) if val.trim() == "1" => {
            debug!("IPv6 forwarding is enabled");
        }
        Ok(_) => {
            error!(
                "IPv6 forwarding is disabled. Enable with: \
                 sysctl -w net.ipv6.conf.all.forwarding=1"
            );
            std::process::exit(1);
        }
        Err(e) => {
            error!(error = %e, "Could not check IPv6 forwarding state");
            std::process::exit(1);
        }
    }
}

/// Whether proxy NDP is on for `lan_interface`, read from the sysctl tree
/// under `conf` (normally `/proc/sys/net/ipv6/conf`). The kernel answers a
/// Neighbor Solicitation from a proxy entry when either `all/proxy_ndp` or the
/// interface's own `proxy_ndp` is set. `None` when neither file can be read.
fn proxy_on(conf: &std::path::Path, lan_interface: &str) -> Option<bool> {
    let read = |dir: &str| {
        std::fs::read_to_string(conf.join(dir).join("proxy_ndp"))
            .ok()
            .map(|v| v.trim() != "0")
    };
    match (read("all"), read(lan_interface)) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (None, None) => None,
        _ => Some(false),
    }
}

/// Warn when proxy NDP is off for `lan_interface`.
///
/// The gateway answers LAN hosts' Neighbor Solicitations for pool addresses
/// with proxy NDP entries, which the kernel ignores unless proxy NDP is on.
/// A LAN that reaches the pool through a route to the gateway (for example
/// one the gateway's router advertisements carry) does not need it, so this
/// warns rather than stopping the gateway.
pub fn check_proxy(lan_interface: &str) {
    let conf = std::path::Path::new("/proc/sys/net/ipv6/conf");
    match proxy_on(conf, lan_interface) {
        Some(true) => debug!(interface = %lan_interface, "Proxy NDP is enabled"),
        Some(false) => warn!(
            interface = %lan_interface,
            "Proxy NDP is disabled, so LAN hosts that resolve pool addresses on-link get no \
             answer. Enable with: sysctl -w net.ipv6.conf.all.proxy_ndp=1"
        ),
        None => warn!(interface = %lan_interface, "Could not check the proxy NDP state"),
    }
}

/// The index of the network interface named `name`.
///
/// A name holding a NUL byte cannot name an interface and is refused as
/// invalid input; an unknown name fails with the lookup's own error.
pub(crate) fn iface_index(name: &str) -> Result<u32, std::io::Error> {
    let name = std::ffi::CString::new(name)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `name` is a NUL-terminated string that outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(index)
}

/// Check that a network interface exists, returning its index.
pub async fn check_interface_exists(name: &str) -> Result<u32, std::io::Error> {
    let index = iface_index(name)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::NotFound, e.to_string()))?;
    debug!(interface = %name, index, "Interface found");
    Ok(index)
}

/// The interface the host routes `addr` out of, as `ip -6 route get` reports
/// it, or `None` when the lookup names none.
pub async fn route_interface(addr: Ipv6Addr) -> Result<Option<String>, std::io::Error> {
    let output = tokio::process::Command::new("ip")
        .args(["-6", "route", "get", &addr.to_string()])
        .output()
        .await?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "ip -6 route get {addr}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(route_dev(&String::from_utf8_lossy(&output.stdout)))
}

/// The interface named after `dev` in one `ip -6 route get` answer.
fn route_dev(output: &str) -> Option<String> {
    let mut words = output.split_whitespace();
    words.find(|w| *w == "dev")?;
    words.next().map(str::to_string)
}

/// Manages proxy NDP entries and routes for gateway virtual IPs.
pub struct NetSetup {
    lan_interface: String,
    /// Proxy NDP entries added during this run (for cleanup).
    proxy_entries: Vec<Ipv6Addr>,
    /// Whether a route was added for the pool range.
    route_added: bool,
    pool_cidr: String,
}

impl NetSetup {
    /// Create a new network setup manager.
    pub fn new(lan_interface: String, pool_cidr: String) -> Self {
        Self {
            lan_interface,
            proxy_entries: Vec::new(),
            route_added: false,
            pool_cidr,
        }
    }

    /// Add a local route for the virtual IP pool range.
    ///
    /// The `local` route tells the kernel to accept packets destined for
    /// addresses in the pool as locally-owned, enabling NAT processing.
    /// Uses `dev lo` because local routes don't need to reference the LAN
    /// interface — the kernel matches on the routing table regardless of
    /// which interface the packet arrives on. LAN traffic to a mapped
    /// address is translated in the NAT table's prerouting chain and the
    /// gateway host's own in its output chain; traffic to a pool address
    /// with no mapping is rejected in its input chain.
    pub async fn add_pool_route(&mut self) -> Result<(), std::io::Error> {
        let output = tokio::process::Command::new("ip")
            .args(["-6", "route", "add", "local", &self.pool_cidr, "dev", "lo"])
            .output()
            .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // "File exists": the route is already present, most likely left
            // by an earlier run that did not clean up. It is taken over, so
            // this run's cleanup removes it.
            if stderr.contains("File exists") {
                self.route_added = true;
                info!(cidr = %self.pool_cidr, "Pool route already present; taking it over");
                return Ok(());
            }
            return Err(std::io::Error::other(format!(
                "Failed to add pool route: {stderr}"
            )));
        }

        self.route_added = true;
        info!(cidr = %self.pool_cidr, "Added local pool route");
        Ok(())
    }

    /// Add a proxy NDP entry for a virtual IP on the LAN interface.
    pub async fn add_proxy_ndp(&mut self, addr: Ipv6Addr) -> Result<(), std::io::Error> {
        if proxy_add(Path::new("ip"), addr, &self.lan_interface).await? {
            self.proxy_entries.push(addr);
        }
        Ok(())
    }

    /// Remove a proxy NDP entry.
    pub async fn remove_proxy_ndp(&mut self, addr: Ipv6Addr) -> Result<(), std::io::Error> {
        let result = proxy_del(Path::new("ip"), addr, &self.lan_interface).await;
        self.proxy_entries.retain(|a| *a != addr);
        result
    }

    /// Remove every proxy NDP entry on the LAN interface that lies inside
    /// the pool, whoever added it, and return how many were removed.
    ///
    /// An earlier run that did not clean up (a crash, a kill) leaves entries
    /// that no later run would otherwise remove, since a run removes only
    /// the entries it added. Run at start, before any address is issued, and
    /// again at cleanup.
    pub async fn sweep_proxy(&mut self) -> usize {
        let output = tokio::process::Command::new("ip")
            .args(["-6", "neigh", "show", "proxy", "dev", &self.lan_interface])
            .output()
            .await;
        let listed = match output {
            Ok(o) if o.status.success() => proxy_addrs(&String::from_utf8_lossy(&o.stdout)),
            Ok(o) => {
                warn!(
                    error = %String::from_utf8_lossy(&o.stderr).trim(),
                    "Failed to list proxy NDP entries"
                );
                return 0;
            }
            Err(e) => {
                warn!(error = %e, "Failed to run ip neigh show");
                return 0;
            }
        };
        let mut removed = 0usize;
        let mut failed = 0usize;
        let mut last_error = None;
        let in_pool: Vec<Ipv6Addr> = listed
            .into_iter()
            .filter(|a| in_cidr(*a, &self.pool_cidr))
            .collect();
        for addr in in_pool {
            match self.remove_proxy_ndp(addr).await {
                Ok(()) => removed += 1,
                Err(e) => {
                    failed += 1;
                    last_error = Some(e);
                }
            }
        }
        if let Some(e) = last_error {
            warn!(failed, error = %e, "Failed to remove proxy NDP entries in the pool");
        }
        removed
    }

    /// Clean up all proxy NDP entries and routes added during this run, and
    /// any proxy NDP entry left in the pool by an earlier one.
    pub async fn cleanup(&mut self) {
        // Remove proxy NDP entries, with one line for all failures.
        let entries: Vec<Ipv6Addr> = self.proxy_entries.clone();
        let mut failed = 0usize;
        let mut last_error = None;
        for addr in entries {
            if let Err(e) = self.remove_proxy_ndp(addr).await {
                failed += 1;
                last_error = Some(e);
            }
        }
        if let Some(e) = last_error {
            warn!(failed, error = %e, "Failed to remove proxy NDP entries at shutdown");
        }
        self.sweep_proxy().await;

        // Remove pool route
        if self.route_added {
            let output = tokio::process::Command::new("ip")
                .args(["-6", "route", "del", "local", &self.pool_cidr, "dev", "lo"])
                .output()
                .await;

            match output {
                Ok(o) if o.status.success() => {
                    info!(cidr = %self.pool_cidr, "Removed pool route");
                }
                Ok(o) => {
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    warn!(error = %stderr.trim(), "Failed to remove pool route");
                }
                Err(e) => {
                    warn!(error = %e, "Failed to run ip route del");
                }
            }
            self.route_added = false;
        }
    }
}

/// Add the proxy NDP entry for `addr` on `lan` with `program` standing for
/// `ip`. Returns whether it was added now: an entry already present is
/// left as it is.
async fn proxy_add(program: &Path, addr: Ipv6Addr, lan: &str) -> Result<bool, std::io::Error> {
    let output = tokio::process::Command::new(program)
        .args(["-6", "neigh", "add", "proxy", &addr.to_string(), "dev", lan])
        .kill_on_drop(true)
        .output()
        .await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("File exists") {
            debug!(addr = %addr, "Proxy NDP entry already exists");
            return Ok(false);
        }
        return Err(std::io::Error::other(format!(
            "Failed to add proxy NDP: {stderr}"
        )));
    }
    debug!(addr = %addr, iface = %lan, "Added proxy NDP entry");
    Ok(true)
}

/// Remove the proxy NDP entry for `addr` on `lan` with `program` standing
/// for `ip`. An entry already gone is not an error.
async fn proxy_del(program: &Path, addr: Ipv6Addr, lan: &str) -> Result<(), std::io::Error> {
    let output = tokio::process::Command::new(program)
        .args(["-6", "neigh", "del", "proxy", &addr.to_string(), "dev", lan])
        .kill_on_drop(true)
        .output()
        .await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // "No such file": the entry was already gone.
        if !stderr.contains("No such file") {
            return Err(std::io::Error::other(format!(
                "Failed to remove proxy NDP: {}",
                stderr.trim()
            )));
        }
    }
    Ok(())
}

/// The most proxy NDP changes [`Neighbours`] runs at once.
const MAX_CHANGES: usize = 8;

/// Applies the proxy NDP changes for new and removed mappings on tasks of
/// their own, so whoever asks for one never waits for `ip`.
///
/// Each change forks `ip -6 neigh`, which takes milliseconds and longer on
/// router hardware. The main loop that drains the pool-event channel asks
/// for one change per event; waiting for each would let a burst of new names
/// fill the channel and hold the resolver's answers back. Changes to one
/// address apply in the order asked, so a removal never overtakes the add it
/// undoes; changes to different addresses run side by side, at most
/// [`MAX_CHANGES`] at once. Outcomes are logged once per change of outcome.
pub struct Neighbours {
    lan_interface: Arc<str>,
    program: Arc<Path>,
    slots: Arc<tokio::sync::Semaphore>,
    /// Every change queued or running.
    tasks: JoinSet<()>,
    /// For each address, what ends when the latest change asked for it
    /// ends, until it does: the next change to that address waits on it.
    last: HashMap<Ipv6Addr, oneshot::Receiver<()>>,
    log: Arc<std::sync::Mutex<NdpLog>>,
}

impl Neighbours {
    /// Changes on `lan_interface`, made with `ip`.
    pub fn new(lan_interface: String) -> Self {
        Self::with_program(lan_interface, Path::new("ip"))
    }

    /// Changes on `lan_interface`, made with `program` standing for `ip`.
    pub(in crate::gateway) fn with_program(lan_interface: String, program: &Path) -> Self {
        Self {
            lan_interface: Arc::from(lan_interface),
            program: Arc::from(program),
            slots: Arc::new(tokio::sync::Semaphore::new(MAX_CHANGES)),
            tasks: JoinSet::new(),
            last: HashMap::new(),
            log: Arc::new(std::sync::Mutex::new(NdpLog::default())),
        }
    }

    /// Queue adding the entry for `virtual_ip` once `rules` says the
    /// mapping's NAT rules are in place, then setting `ready`. Returns at
    /// once; must be called on a Tokio runtime.
    ///
    /// When `rules` is dropped untold, no entry is added and `ready` is
    /// dropped unset. A failed add is logged and `ready` is still set: a LAN
    /// that reaches the pool through a route to the gateway needs no proxy
    /// entry, and the NAT rules are what the address cannot work without.
    pub fn add(
        &mut self,
        virtual_ip: Ipv6Addr,
        rules: tokio::sync::oneshot::Receiver<()>,
        ready: tokio::sync::watch::Sender<bool>,
    ) {
        self.change(virtual_ip, Some((rules, ready)));
    }

    /// Queue removing the entry for `virtual_ip`. Returns at once; must be
    /// called on a Tokio runtime.
    pub fn remove(&mut self, virtual_ip: Ipv6Addr) {
        self.change(virtual_ip, None);
    }

    /// Changes queued or running.
    pub fn pending(&mut self) -> usize {
        while self.tasks.try_join_next().is_some() {}
        self.tasks.len()
    }

    /// Wait until every change queued so far has ended. Each change is
    /// forgotten as it ends, so a wait cut short leaves the rest queued.
    pub async fn settle(&mut self) {
        while self.tasks.join_next().await.is_some() {}
    }

    /// Wait at most `timeout` for the changes still queued or running, then
    /// abort the rest, and return how many were aborted. Returns once every
    /// aborted change has been dropped, which kills its `ip`, so a change
    /// abandoned here does not land after the cleanup sweep that follows a
    /// stop. An `ip` already past its netlink request when it is killed has
    /// made its change; that sweep removes such an entry, being later.
    pub async fn finish(mut self, timeout: Duration) -> usize {
        if tokio::time::timeout(timeout, self.settle()).await.is_ok() {
            return 0;
        }
        let left = self.pending();
        self.tasks.shutdown().await;
        left
    }

    /// Queue one change, after any earlier change to the same address: an
    /// add, gated on its rules and telling its waiter, or a removal.
    fn change(
        &mut self,
        virtual_ip: Ipv6Addr,
        add: Option<(
            tokio::sync::oneshot::Receiver<()>,
            tokio::sync::watch::Sender<bool>,
        )>,
    ) {
        self.last
            .retain(|_, done| matches!(done.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        let before = self.last.remove(&virtual_ip);
        let (ended, done) = oneshot::channel::<()>();
        let lan = Arc::clone(&self.lan_interface);
        let program = Arc::clone(&self.program);
        let slots = Arc::clone(&self.slots);
        let log = Arc::clone(&self.log);
        self.tasks.spawn(async move {
            // Dropped when this change ends, however it ends, which lets the
            // next change to this address start.
            let _ended = ended;
            if let Some(before) = before {
                let _ = before.await;
            }
            let ready = match add {
                Some((rules, ready)) => {
                    if rules.await.is_err() {
                        return;
                    }
                    Some(ready)
                }
                None => None,
            };
            let Ok(slot) = slots.acquire_owned().await else {
                return;
            };
            let result = if ready.is_some() {
                proxy_add(&program, virtual_ip, &lan).await.map(|_| ())
            } else {
                proxy_del(&program, virtual_ip, &lan).await
            };
            drop(slot);
            let report = {
                let mut log = log.lock().unwrap_or_else(|e| e.into_inner());
                if ready.is_some() {
                    log.observe_add(virtual_ip, &result)
                } else {
                    log.observe_remove(virtual_ip, &result)
                }
            };
            report_proxy(report, ready.is_some(), virtual_ip, &result);
            if let Some(ready) = ready {
                ready.send_replace(true);
            }
        });
        self.last.insert(virtual_ip, done);
    }
}

/// Log a proxy NDP outcome once per change of outcome: the first failure,
/// or a changed one, at `error!` for an add and `warn!` for a removal;
/// repeats at `debug!` with the same text; one line on recovery.
fn report_proxy(
    report: RetryReport,
    add: bool,
    virtual_ip: Ipv6Addr,
    result: &Result<(), std::io::Error>,
) {
    match (report, result, add) {
        (RetryReport::Failed, Err(e), true) => {
            error!(error = %e, virtual_ip = %virtual_ip, "Failed to add proxy NDP")
        }
        (RetryReport::Repeated, Err(e), true) => {
            debug!(error = %e, virtual_ip = %virtual_ip, "Failed to add proxy NDP")
        }
        (RetryReport::Failed, Err(e), false) => {
            warn!(error = %e, virtual_ip = %virtual_ip, "Failed to remove proxy NDP")
        }
        (RetryReport::Repeated, Err(e), false) => {
            debug!(error = %e, virtual_ip = %virtual_ip, "Failed to remove proxy NDP")
        }
        (RetryReport::Recovered, _, true) => info!("Proxy NDP add recovered"),
        (RetryReport::Recovered, _, false) => info!("Proxy NDP removal recovered"),
        _ => {}
    }
}

/// The addresses listed by `ip -6 neigh show proxy dev <lan>`, one entry
/// per line with the address first; lines that do not start with an address
/// are skipped.
fn proxy_addrs(output: &str) -> Vec<Ipv6Addr> {
    output
        .lines()
        .filter_map(|line| line.split_whitespace().next()?.parse().ok())
        .collect()
}

/// Whether `addr` lies inside `cidr`, an IPv6 prefix written `addr/len`;
/// false when `cidr` does not parse.
fn in_cidr(addr: Ipv6Addr, cidr: &str) -> bool {
    let Some((network, len)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(network), Ok(len)) = (network.parse::<Ipv6Addr>(), len.parse::<u32>()) else {
        return false;
    };
    if len > 128 {
        return false;
    }
    let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
    u128::from(addr) & mask == u128::from(network) & mask
}

/// Proxy NDP outcomes, latched per direction.
///
/// Each added entry comes from a LAN host naming a new name, and with
/// eviction each also brings a removal, so a persistent `ip -6 neigh` failure
/// would otherwise log a line per name. An error that names its address
/// counts as the same error for every address.
#[derive(Debug, Default)]
pub struct NdpLog {
    add: RetryLog,
    remove: RetryLog,
}

impl NdpLog {
    /// Record the outcome of adding the entry for `addr`.
    pub fn observe_add(
        &mut self,
        addr: Ipv6Addr,
        result: &Result<(), std::io::Error>,
    ) -> RetryReport {
        self.add.observe_message(failure_text(addr, result))
    }

    /// Record the outcome of removing the entry for `addr`.
    pub fn observe_remove(
        &mut self,
        addr: Ipv6Addr,
        result: &Result<(), std::io::Error>,
    ) -> RetryReport {
        self.remove.observe_message(failure_text(addr, result))
    }
}

/// A failure's text with `addr`'s own text taken out.
fn failure_text(addr: Ipv6Addr, result: &Result<(), std::io::Error>) -> Option<String> {
    result
        .as_ref()
        .err()
        .map(|e| e.to_string().replace(&addr.to_string(), "<addr>"))
}

#[cfg(test)]
#[path = "tests/net.rs"]
mod proxy_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(addr: Ipv6Addr, why: &str) -> Result<(), std::io::Error> {
        Err(std::io::Error::other(format!(
            "Failed to add proxy NDP: {why} for {addr}"
        )))
    }

    #[test]
    fn proxy_ndp_failures_log_once_per_change_of_outcome() {
        let mut log = NdpLog::default();
        let addrs: Vec<Ipv6Addr> = (1..=10u16)
            .map(|i| Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, i))
            .collect();

        let reports: Vec<RetryReport> = addrs
            .iter()
            .map(|a| {
                log.observe_add(
                    *a,
                    &failure(*a, "RTNETLINK answers: Operation not permitted"),
                )
            })
            .collect();
        assert_eq!(reports[0], RetryReport::Failed);
        assert!(
            reports[1..].iter().all(|r| *r == RetryReport::Repeated),
            "an error naming its address must not count as a new error per name: {reports:?}"
        );

        // Removal keeps its own latch: its first failure is reported even
        // while the same error is latched for adds.
        assert_eq!(
            log.observe_remove(
                addrs[3],
                &failure(addrs[3], "RTNETLINK answers: Operation not permitted")
            ),
            RetryReport::Failed
        );

        assert_eq!(
            log.observe_add(
                addrs[0],
                &failure(addrs[0], "RTNETLINK answers: No buffer space")
            ),
            RetryReport::Failed,
            "a different error is a new outcome"
        );
        assert_eq!(log.observe_add(addrs[1], &Ok(())), RetryReport::Recovered);
        assert_eq!(log.observe_add(addrs[2], &Ok(())), RetryReport::Clean);
    }
}
