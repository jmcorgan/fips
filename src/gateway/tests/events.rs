//! Tests that applying pool events never waits on a proxy NDP change, so a
//! burst of new names drains the pool-event channel while `ip` is slow; that
//! proxy NDP changes to one address apply in the order asked; and that a new
//! mapping is confirmed to the resolver only once the NAT worker has its
//! rules in the table and its proxy entry has been added.
//!
//! A shell script in a temporary directory stands for `ip`: it appends its
//! arguments to a log and sleeps, so the tests need no root and touch no
//! interface.

use super::*;
use crate::gateway::nat::{NatApplied, NatTable};
use crate::gateway::shutdown::EVENT_CAPACITY;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, watch};

/// A NAT table that applies every command at once.
struct InstantTable;

impl NatTable for InstantTable {
    fn apply(&mut self, commands: &[NatCommand]) -> NatApplied {
        NatApplied {
            outcomes: commands.iter().map(|c| (*c, Ok(()))).collect(),
            removed: Vec::new(),
        }
    }

    fn retry_pending(&mut self) -> (Result<bool, NatError>, Vec<(Ipv6Addr, Ipv6Addr)>) {
        (Ok(false), Vec::new())
    }

    fn mapping_count(&self) -> usize {
        0
    }

    fn cleanup(self: Box<Self>) -> Result<(), NatError> {
        Ok(())
    }
}

/// A NAT table whose first `refusals` batches the kernel refuses, and which
/// applies every later one.
struct RefusingTable {
    refusals: Arc<AtomicUsize>,
}

impl NatTable for RefusingTable {
    fn apply(&mut self, commands: &[NatCommand]) -> NatApplied {
        let refused = self
            .refusals
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        let result = || {
            if refused {
                Err(NatError::Nftables("refused".into()))
            } else {
                Ok(())
            }
        };
        NatApplied {
            outcomes: commands.iter().map(|c| (*c, result())).collect(),
            removed: Vec::new(),
        }
    }

    fn retry_pending(&mut self) -> (Result<bool, NatError>, Vec<(Ipv6Addr, Ipv6Addr)>) {
        (Ok(false), Vec::new())
    }

    fn mapping_count(&self) -> usize {
        0
    }

    fn cleanup(self: Box<Self>) -> Result<(), NatError> {
        Ok(())
    }
}

/// Mesh address `n`.
fn mesh(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfd77, 0, 0, 0, 0, 0, 0, n)
}

/// A new-mapping event for pool address `n`, and the flag it sets.
fn created(n: u16) -> (PoolEvent, watch::Receiver<bool>) {
    let (ready, confirmed) = watch::channel(false);
    let event = PoolEvent::MappingCreated {
        virtual_ip: vip(n),
        mesh_addr: mesh(n),
        ready,
    };
    (event, confirmed)
}

/// Queue adding the entry for pool address `n` with its rules already in
/// place, as an applied add; returns the flag it sets.
fn add_applied(neighbours: &mut Neighbours, n: u16) -> watch::Receiver<bool> {
    let (applied, rules) = oneshot::channel();
    applied.send(()).unwrap();
    let (ready, confirmed) = watch::channel(false);
    neighbours.add(vip(n), rules, ready);
    confirmed
}

/// Wait at most `within` for `confirmed` to be set; `Some(true)` when it is,
/// `Some(false)` when it was dropped unset, `None` on time out.
async fn outcome(confirmed: &mut watch::Receiver<bool>, within: Duration) -> Option<bool> {
    match tokio::time::timeout(within, confirmed.wait_for(|set| *set)).await {
        Ok(Ok(_)) => Some(true),
        Ok(Err(_)) => Some(false),
        Err(_) => None,
    }
}

/// A stand-in for `ip` in `dir`: it appends its arguments to `calls` and
/// sleeps `add_secs` on an add and `del_secs` on a removal.
fn slow_ip(dir: &Path, add_secs: &str, del_secs: &str) -> (PathBuf, PathBuf) {
    let calls = dir.join("calls");
    let program = dir.join("ip");
    let script = format!(
        "#!/bin/sh\ncase \"$3\" in add) sleep {add_secs} ;; del) sleep {del_secs} ;; esac\n\
         echo \"$3 $5\" >> {}\n",
        calls.display()
    );
    std::fs::write(&program, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    (program, calls)
}

/// The stand-in's log: one `<add|del> <address>` per change, in the order
/// the changes finished.
fn calls(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

/// Pool address `n`.
fn vip(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, n)
}

/// One more name than the pool's burst and the channel can take together
/// arrives while each proxy NDP change takes 100 ms. The sender is never
/// held back: every event is taken off the channel at once, and every
/// change still lands.
#[tokio::test]
async fn a_burst_of_new_names_drains_the_event_channel_while_proxy_ndp_is_slow() {
    const NAMES: u16 = 100;
    let dir = tempfile::tempdir().unwrap();
    let (program, log) = slow_ip(dir.path(), "0.1", "0");
    let mut neighbours = Neighbours::with_program("lan0".to_string(), &program);
    let (mut nat, _reports) = NatDriver::start(Box::new(InstantTable));

    let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(EVENT_CAPACITY);
    let producer = tokio::spawn(async move {
        let started = Instant::now();
        let mut flags = Vec::new();
        for n in 1..=NAMES {
            let (event, confirmed) = created(n);
            flags.push(confirmed);
            event_tx.send(event).await.unwrap();
        }
        (started.elapsed(), flags)
    });
    while let Some(event) = event_rx.recv().await {
        apply(event, &mut nat, &mut neighbours).await.unwrap();
    }
    let (held, flags) = producer.await.unwrap();
    assert!(
        held < Duration::from_secs(1),
        "the sender was held {held:?} sending {NAMES} events while proxy NDP was slow"
    );

    tokio::time::timeout(Duration::from_secs(10), neighbours.settle())
        .await
        .expect("every proxy NDP change ends");
    let made = calls(&log);
    assert_eq!(made.len(), usize::from(NAMES), "{made:?}");
    assert!(made.iter().all(|c| c.starts_with("add ")), "{made:?}");
    assert!(
        flags.iter().all(|f| *f.borrow()),
        "every new mapping was confirmed"
    );
    nat.shutdown(Duration::from_secs(1)).unwrap();
}

/// An add, a removal and a second add of one address apply in that order
/// even when an add takes longer than a removal, while a change to another
/// address does not wait for them.
#[tokio::test]
async fn proxy_ndp_changes_to_one_address_apply_in_the_order_asked() {
    let dir = tempfile::tempdir().unwrap();
    let (program, log) = slow_ip(dir.path(), "0.2", "0");
    let mut neighbours = Neighbours::with_program("lan0".to_string(), &program);

    let _first = add_applied(&mut neighbours, 1);
    neighbours.remove(vip(1));
    let _second = add_applied(&mut neighbours, 1);
    neighbours.remove(vip(2));
    tokio::time::timeout(Duration::from_secs(5), neighbours.settle())
        .await
        .expect("every proxy NDP change ends");

    let made = calls(&log);
    let one: Vec<&str> = made
        .iter()
        .filter(|c| c.ends_with(" fd01::1"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        one,
        ["add fd01::1", "del fd01::1", "add fd01::1"],
        "{made:?}"
    );
    assert_eq!(
        made.first().map(String::as_str),
        Some("del fd01::2"),
        "the other address's removal waited behind the first address: {made:?}"
    );
}

/// A stop waits for proxy NDP changes only up to its bound, then abandons
/// the rest.
#[tokio::test]
async fn finishing_abandons_proxy_ndp_changes_still_running_at_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let (program, _log) = slow_ip(dir.path(), "5", "0");
    let mut neighbours = Neighbours::with_program("lan0".to_string(), &program);
    let _first = add_applied(&mut neighbours, 1);
    let _second = add_applied(&mut neighbours, 2);
    assert_eq!(neighbours.pending(), 2);

    let started = Instant::now();
    let abandoned = neighbours.finish(Duration::from_millis(200)).await;
    let took = started.elapsed();
    assert_eq!(abandoned, 2);
    assert!(took < Duration::from_secs(2), "finishing took {took:?}");
}

/// A new mapping is confirmed only once its rules are in the table and its
/// proxy entry has been added, not when its event is taken off the channel.
#[tokio::test]
async fn a_new_mapping_is_confirmed_once_its_rules_are_applied_and_its_proxy_entry_added() {
    let dir = tempfile::tempdir().unwrap();
    let (program, log) = slow_ip(dir.path(), "0.3", "0");
    let mut neighbours = Neighbours::with_program("lan0".to_string(), &program);
    let (mut nat, _reports) = NatDriver::start(Box::new(InstantTable));

    let (event, mut confirmed) = created(1);
    apply(event, &mut nat, &mut neighbours).await.unwrap();
    assert_eq!(
        outcome(&mut confirmed, Duration::from_millis(100)).await,
        None,
        "confirmed before the proxy entry was added"
    );
    assert_eq!(
        outcome(&mut confirmed, Duration::from_secs(5)).await,
        Some(true)
    );
    assert_eq!(calls(&log), ["add fd01::1"]);
    nat.shutdown(Duration::from_secs(1)).unwrap();
}

/// A new mapping whose rebuild the kernel refuses is not confirmed, and no
/// proxy entry is added for it, until a later rebuild succeeds; then both
/// it and the later mapping are confirmed.
#[tokio::test]
async fn a_mapping_whose_rebuild_is_refused_is_confirmed_only_after_a_later_rebuild_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let (program, log) = slow_ip(dir.path(), "0", "0");
    let mut neighbours = Neighbours::with_program("lan0".to_string(), &program);
    let (mut nat, _reports) = NatDriver::start(Box::new(RefusingTable {
        refusals: Arc::new(AtomicUsize::new(1)),
    }));

    let (event, mut first) = created(1);
    apply(event, &mut nat, &mut neighbours).await.unwrap();
    assert_eq!(
        outcome(&mut first, Duration::from_millis(300)).await,
        None,
        "a mapping whose rules were refused was confirmed"
    );
    assert!(calls(&log).is_empty(), "{:?}", calls(&log));

    let (event, mut second) = created(2);
    apply(event, &mut nat, &mut neighbours).await.unwrap();
    assert_eq!(
        outcome(&mut second, Duration::from_secs(5)).await,
        Some(true)
    );
    assert_eq!(
        outcome(&mut first, Duration::from_secs(5)).await,
        Some(true)
    );
    let mut made = calls(&log);
    made.sort();
    assert_eq!(made, ["add fd01::1", "add fd01::2"]);
    nat.shutdown(Duration::from_secs(1)).unwrap();
}

/// A mapping removed while its refused rules wait for a retry is never
/// confirmed: its flag is dropped unset and no proxy entry is added.
#[tokio::test]
async fn a_mapping_removed_before_its_rules_are_in_place_is_never_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let (program, log) = slow_ip(dir.path(), "0", "0");
    let mut neighbours = Neighbours::with_program("lan0".to_string(), &program);
    let (mut nat, _reports) = NatDriver::start(Box::new(RefusingTable {
        refusals: Arc::new(AtomicUsize::new(1)),
    }));

    let (event, mut confirmed) = created(1);
    apply(event, &mut nat, &mut neighbours).await.unwrap();
    assert_eq!(
        outcome(&mut confirmed, Duration::from_millis(300)).await,
        None
    );
    apply(
        PoolEvent::MappingRemoved {
            virtual_ip: vip(1),
            mesh_addr: mesh(1),
        },
        &mut nat,
        &mut neighbours,
    )
    .await
    .unwrap();
    assert_eq!(
        outcome(&mut confirmed, Duration::from_secs(5)).await,
        Some(false)
    );
    neighbours.settle().await;
    assert_eq!(calls(&log), ["del fd01::1"]);
    nat.shutdown(Duration::from_secs(1)).unwrap();
}
