//! Tests of the pool's state writes after a crash restart, and of conntrack
//! reads limited to the pool prefix.

use super::*;

/// A node address for index `i`.
fn node(i: u8) -> NodeAddr {
    let mut bytes = [0u8; 16];
    bytes[0] = 0x01;
    bytes[15] = i;
    NodeAddr::from_bytes(bytes)
}

/// The mesh address for index `i`, outside the pool prefix.
fn mesh(i: u8) -> Ipv6Addr {
    Ipv6Addr::new(0xfd9a, 0, 0, 0, 0, 0, 0, u16::from(i))
}

/// A seven-address pool restarted from a state that held every offset for
/// `hold` seconds, with its start write confirmed and the reads a started
/// pool needs taken while the hold still runs: the next allocation after the
/// hold ends it, with no tick between.
fn restarted_pool(t0: Instant, hold: u64) -> VirtualIpPool {
    let state = PoolState {
        version: 1,
        pool: "fd01::/125".to_string(),
        total: 7,
        from: 1,
        span: 7,
        held: Vec::new(),
        hold_secs: hold,
    };
    let mut pool =
        VirtualIpPool::start("fd01::/125", 60, 60, PoolStart::Restored(state), t0).unwrap();
    let request = pool
        .mark_request()
        .expect("a started pool asks for a write");
    pool.confirm_mark(&request);
    for k in 0..MAX_ABSENT_READS {
        pool.tick(
            t0 + Duration::from_secs(u64::from(k)),
            &ConntrackSnapshot::empty_read(),
        );
    }
    assert!(
        matches!(
            pool.allocate_at(node(1), mesh(1), "a.fips", t0),
            Err(PoolError::Exhausted(_))
        ),
        "every offset is held from the previous run"
    );
    pool
}

/// Whether `signal` holds a stored permit, taking it if so.
async fn signalled(signal: &tokio::sync::Notify) -> bool {
    // A zero timeout still polls the future once, which takes a stored permit.
    tokio::time::timeout(Duration::ZERO, signal.notified())
        .await
        .is_ok()
}

#[tokio::test]
async fn a_restart_hold_ending_inside_an_allocation_refuses_until_a_state_write() {
    let t0 = Instant::now();
    let mut pool = restarted_pool(t0, 30);
    let signal = pool.mark_signal();
    assert!(
        !signalled(&signal).await,
        "a refusal while every offset is held asks for no write"
    );
    let past = t0 + Duration::from_secs(31);

    assert!(
        matches!(
            pool.allocate_at(node(1), mesh(1), "a.fips", past),
            Err(PoolError::AwaitingMark)
        ),
        "the released offsets lie past the durable mark"
    );
    let request = pool
        .mark_request()
        .expect("the refusal leaves a state write due at once");
    assert!(
        signalled(&signal).await,
        "the refusal signals the writer, which need not wait for a tick"
    );

    pool.confirm_mark(&request);
    assert!(
        pool.allocate_at(node(1), mesh(1), "a.fips", past).is_ok(),
        "one confirmed write lets the next name through, with no tick"
    );
}

/// The pool prefix the conntrack tests read for.
const POOL: (Ipv6Addr, u8) = (Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 0), 120);

/// A conntrack table as `/proc/net/nf_conntrack` prints it: a client's flow
/// to pool address `fd01::5`, answered by its mesh node; two flows the
/// gateway routes that name no pool address, one answered and one not; and a
/// flow whose only pool address is its reply destination, `fd01::9`.
const MIXED_TABLE: &str = "\
ipv6     10 tcp      6 431999 ESTABLISHED \
src=fd02:0000:0000:0000:0000:0000:0000:0020 dst=fd01:0000:0000:0000:0000:0000:0000:0005 \
sport=45678 dport=8000 \
src=fd9a:0000:0000:0000:0000:0000:0000:0002 dst=fd9a:0000:0000:0000:0000:0000:0000:0001 \
sport=8000 dport=45678 [ASSURED] mark=0 use=1
ipv6     10 tcp      6 431999 ESTABLISHED \
src=2001:0db8:0000:0000:0000:0000:0000:0010 dst=2001:0db8:0000:0000:0000:0000:0000:0020 \
sport=40000 dport=443 \
src=2001:0db8:0000:0000:0000:0000:0000:0020 dst=2001:0db8:0000:0000:0000:0000:0000:0010 \
sport=443 dport=40000 [ASSURED] mark=0 use=1
ipv6     10 udp      17 29 \
src=2001:0db8:0000:0000:0000:0000:0000:0011 dst=2001:0db8:0000:0000:0000:0000:0000:0021 \
sport=5353 dport=53 [UNREPLIED] \
src=2001:0db8:0000:0000:0000:0000:0000:0021 dst=2001:0db8:0000:0000:0000:0000:0000:0011 \
sport=53 dport=5353 mark=0 use=1
ipv6     10 tcp      6 431999 ESTABLISHED \
src=2001:0db8:0000:0000:0000:0000:0000:0030 dst=2001:0db8:0000:0000:0000:0000:0000:0040 \
sport=40001 dport=80 \
src=2001:0db8:0000:0000:0000:0000:0000:0040 dst=fd01:0000:0000:0000:0000:0000:0000:0009 \
sport=80 dport=40001 [ASSURED] mark=0 use=1
";

/// Every address a snapshot holds anything for.
fn keys(snapshot: &ConntrackSnapshot) -> HashSet<Ipv6Addr> {
    snapshot
        .sessions
        .keys()
        .chain(snapshot.bindings.keys())
        .chain(snapshot.replied.keys())
        .copied()
        .collect()
}

/// Whether `addr` lies in `POOL`.
fn in_pool(addr: Ipv6Addr) -> bool {
    Scope::new(POOL.0, POOL.1).contains(addr)
}

/// Assert that `scoped` holds exactly what `whole` holds for pool addresses,
/// which is all the pool looks up.
pub(in crate::gateway) fn assert_view(scoped: &ConntrackSnapshot, whole: &ConntrackSnapshot) {
    let pool_sessions: HashMap<_, _> = whole
        .sessions
        .iter()
        .filter(|(addr, _)| in_pool(**addr))
        .map(|(addr, n)| (*addr, *n))
        .collect();
    let pool_bindings: HashMap<_, _> = whole
        .bindings
        .iter()
        .filter(|(addr, _)| in_pool(**addr))
        .map(|(addr, sources)| (*addr, sources.clone()))
        .collect();
    let pool_replied: HashMap<_, _> = whole
        .replied
        .iter()
        .filter(|(addr, _)| in_pool(**addr))
        .map(|(addr, sources)| (*addr, sources.clone()))
        .collect();
    assert_eq!(scoped.sessions, pool_sessions);
    assert_eq!(scoped.bindings, pool_bindings);
    assert_eq!(scoped.replied, pool_replied);
    assert_eq!(scoped.read, whole.read);
}

#[test]
fn a_proc_read_within_the_pool_prefix_keeps_no_other_address() {
    let whole = parse_conntrack(MIXED_TABLE);
    assert!(
        keys(&whole).iter().any(|addr| !in_pool(*addr)),
        "the fixture names addresses outside the pool"
    );

    let scoped = parse_into(MIXED_TABLE, ConntrackSnapshot::empty_within(POOL.0, POOL.1));

    let outside: Vec<_> = keys(&scoped).into_iter().filter(|a| !in_pool(*a)).collect();
    assert!(outside.is_empty(), "kept outside the pool: {outside:?}");
}

#[test]
fn a_proc_read_within_the_pool_prefix_gives_the_pool_the_same_view() {
    let whole = parse_conntrack(MIXED_TABLE);
    let scoped = parse_into(MIXED_TABLE, ConntrackSnapshot::empty_within(POOL.0, POOL.1));

    assert_view(&scoped, &whole);
    let vip: Ipv6Addr = "fd01::5".parse().unwrap();
    let mesh: Ipv6Addr = "fd9a::2".parse().unwrap();
    assert_eq!(scoped.sessions_for(vip), 1);
    assert!(scoped.replied_from(vip, mesh));
    assert_eq!(
        scoped.sessions_for("fd01::9".parse().unwrap()),
        1,
        "a pool address seen only as a reply destination still counts"
    );
}

#[test]
fn a_proc_file_read_within_the_pool_prefix_keeps_only_the_pool_view() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut file, MIXED_TABLE.as_bytes()).unwrap();

    let scoped = read_within(file.path(), POOL.0, POOL.1).unwrap();

    let outside: Vec<_> = keys(&scoped).into_iter().filter(|a| !in_pool(*a)).collect();
    assert!(outside.is_empty(), "kept outside the pool: {outside:?}");
    assert_view(&scoped, &parse_conntrack(MIXED_TABLE));
}

/// A querier whose whole-table read always fails and whose prefix read
/// succeeds, to show which of the two a reader calls.
struct WithinOnly;

impl ConntrackQuerier for WithinOnly {
    fn snapshot(&self) -> Result<ConntrackSnapshot, std::io::Error> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    fn snapshot_within(
        &self,
        network: Ipv6Addr,
        prefix_len: u8,
    ) -> Result<ConntrackSnapshot, std::io::Error> {
        Ok(ConntrackSnapshot::empty_within(network, prefix_len))
    }
}

#[test]
fn the_system_reader_reads_each_source_within_the_prefix() {
    let reader = SystemConntrack::new(WithinOnly, WithinOnly);

    assert!(
        reader.snapshot_within(POOL.0, POOL.1).is_ok(),
        "the proc source's prefix read is used"
    );

    let fallback = SystemConntrack::new(FixedError(std::io::ErrorKind::NotFound), WithinOnly);
    assert!(
        fallback.snapshot_within(POOL.0, POOL.1).is_ok(),
        "with no proc file, the netlink source's prefix read is used"
    );
}

/// A querier that fails every read with one error kind.
struct FixedError(std::io::ErrorKind);

impl ConntrackQuerier for FixedError {
    fn snapshot(&self) -> Result<ConntrackSnapshot, std::io::Error> {
        Err(self.0.into())
    }
}

/// A querier that returns a whole parsed table.
struct WholeTable;

impl ConntrackQuerier for WholeTable {
    fn snapshot(&self) -> Result<ConntrackSnapshot, std::io::Error> {
        Ok(parse_conntrack(MIXED_TABLE))
    }
}

#[test]
fn a_querier_without_its_own_prefix_read_drops_what_lies_outside() {
    let scoped = WholeTable.snapshot_within(POOL.0, POOL.1).unwrap();

    assert!(keys(&scoped).iter().all(|addr| in_pool(*addr)));
    assert_view(&scoped, &parse_conntrack(MIXED_TABLE));
}

#[test]
fn a_scope_wider_than_the_address_or_of_length_zero_is_well_formed() {
    let addr: Ipv6Addr = "2001:db8::1".parse().unwrap();
    assert!(Scope::new(Ipv6Addr::UNSPECIFIED, 0).contains(addr));
    assert!(Scope::new(addr, 128).contains(addr));
    assert!(Scope::new(addr, 200).contains(addr));
    assert!(!Scope::new(addr, 128).contains("2001:db8::2".parse().unwrap()));
}
