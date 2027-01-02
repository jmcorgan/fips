//! Crate-wide generic test helpers.

use fips_core::identity::NodeAddr;
pub(crate) use fips_core::scan::with_lf;

/// Build a `NodeAddr` from a single discriminating byte in position 0.
pub(crate) fn make_node_addr(val: u8) -> NodeAddr {
    let mut bytes = [0u8; 16];
    bytes[0] = val;
    NodeAddr::from_bytes(bytes)
}

std::thread_local! {
    /// Allocations this thread has made.
    static ALLOCATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The test binary's allocator: the system's, counting each thread's
/// allocations.
struct Counting;

// SAFETY: every call is passed to the system allocator unchanged.
unsafe impl std::alloc::GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        // A thread whose counter is already gone, as it exits, counts nothing.
        let _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
        // SAFETY: the caller's contract is the system allocator's.
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        // SAFETY: as above.
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Allocations this thread has made so far, for a test that something on a
/// packet's path makes none. `alloc_zeroed` and `realloc` reach `alloc`.
pub(crate) fn allocations() -> u64 {
    ALLOCATIONS.with(std::cell::Cell::get)
}

/// Collects emitted tracing events so a test can assert on a log line.
///
/// Some behaviour is reported only in the log: a structured field an operator
/// greps on is part of the contract even when no counter or return value
/// carries it. Installed with `tracing::subscriber::with_default`, which is
/// thread-local, so tests running in parallel do not see each other's events.
///
/// Thread-local capture alone is not enough. tracing caches whether anyone is
/// interested in a callsite when the callsite is first used, and while a
/// single subscriber exists it asks only the thread that got there first. A
/// test thread with no subscriber of its own falls back to the global
/// default, and with none set that answers "never", so a capture on another
/// thread that later reaches the same callsite never sees its event. The
/// capture helpers therefore install a quiet global default once per test
/// process. It records nothing, but it answers "sometimes", so the callsite
/// is checked again on every event and the capturing thread's subscriber
/// gets to say yes. Lib tests must not set a tracing global default of their
/// own; use [`capture_logs`], [`capture_logs_scoped`] or
/// [`capture_logs_filtered`].
///
/// One case is still open: a thread that began registering a callsite before
/// the quiet default was installed can store "never" after the first capture
/// has already rebuilt interest. The next capture's registration rebuilds it
/// again and clears that, so only a capture live at that moment can lose an
/// event. Closing it would mean installing the default before any test runs,
/// which libtest has no hook for.
#[derive(Clone, Default)]
pub(crate) struct LogCapture(std::sync::Arc<std::sync::Mutex<Vec<Captured>>>);

/// One captured event: its level, target and message, and its line as
/// [`LogCapture::lines`] gives it.
#[cfg_attr(not(unix), allow(dead_code))]
struct Captured {
    /// The event's level.
    level: tracing::Level,
    /// The event's target, by default the module that emitted it.
    target: &'static str,
    /// The event's message, without its fields.
    message: String,
    /// The level, then each field as ` name=value`.
    line: String,
}

impl LogCapture {
    /// Every captured line, each prefixed with its level.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|event| event.line.clone())
            .collect()
    }

    /// The level, target and message of every captured line, in order, for a
    /// test that compares a run's whole log and not the values in it. Only
    /// tests that run on Unix do.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn records(&self) -> Vec<(tracing::Level, &'static str, String)> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|event| (event.level, event.target, event.message.clone()))
            .collect()
    }

    /// Only the captured lines emitted at WARN.
    pub(crate) fn warnings(&self) -> Vec<String> {
        self.lines()
            .into_iter()
            .filter(|line| line.starts_with("WARN"))
            .collect()
    }

    /// The target of every captured line whose message is exactly
    /// `message`, in order. An operator filters on the target, so where a
    /// line is logged from is part of its contract too.
    pub(crate) fn targets(&self, message: &str) -> Vec<&'static str> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|event| has_message(&event.line, message))
            .map(|event| event.target)
            .collect()
    }

    /// The first captured line whose message is exactly `message`.
    ///
    /// A substring match would let a message match a longer one it is a
    /// prefix of, so the text must be followed by the end of the line or by
    /// another `name=` field.
    pub(crate) fn line(&self, message: &str) -> Option<String> {
        self.lines()
            .into_iter()
            .find(|line| has_message(line, message))
    }

    /// Every captured line whose message is exactly `message`, in order.
    pub(crate) fn lines_with(&self, message: &str) -> Vec<String> {
        self.lines()
            .into_iter()
            .filter(|line| has_message(line, message))
            .collect()
    }
}

/// Whether the captured `line`'s message is exactly `message`.
fn has_message(line: &str, message: &str) -> bool {
    let needle = format!(" message={message}");
    line.match_indices(&needle)
        .any(|(at, _)| ends_value(&line[at + needle.len()..]))
}

/// Whether `rest`, the text after a field value, starts where that value
/// ends: at the end of the line or at a following ` name=` field.
fn ends_value(rest: &str) -> bool {
    let Some(next) = rest.strip_prefix(' ') else {
        return rest.is_empty();
    };
    let token = next.split(' ').next().unwrap_or("");
    token.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The value of field `name` in a captured `line`, up to the next space.
///
/// The leading space is part of the match, so `age_s` does not match inside
/// `pending_age_s=`. Fields whose values contain spaces cannot be read this
/// way.
pub(crate) fn log_field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!(" {name}=");
    let start = line.find(&needle)? + needle.len();
    line[start..].split(' ').next()
}

/// An event's fields: each as ` name=value`, and the message alone.
#[derive(Default)]
struct Fields {
    line: String,
    message: String,
}

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.line
            .push_str(&format!(" {}={:?}", field.name(), value));
        if field.name() == "message" {
            self.message = format!("{value:?}");
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogCapture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let level = *event.metadata().level();
        let mut fields = Fields {
            line: level.to_string(),
            message: String::new(),
        };
        event.record(&mut fields);
        self.0.lock().unwrap().push(Captured {
            level,
            target: event.metadata().target(),
            message: fields.message,
            line: fields.line,
        });
    }
}

/// The process-wide default the capture helpers install; see [`LogCapture`].
///
/// Interested in every callsite but enabled for none, so it records nothing
/// and never makes tracing cache a callsite as uninteresting.
struct QuietDefault;

impl tracing::Subscriber for QuietDefault {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }

    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        false
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        None
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, _: &tracing::Event<'_>) {}

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Install [`QuietDefault`] as the global default, once per test process.
///
/// Panics, on every call, if another global default got there first: capture
/// is then no longer reliable, and a quiet fallback here would bring back the
/// lost-event race without saying so.
fn install_quiet_default() {
    static INSTALLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let installed =
        *INSTALLED.get_or_init(|| tracing::subscriber::set_global_default(QuietDefault).is_ok());
    assert!(
        installed,
        "another tracing global default was set in the lib tests, so log capture \
         is no longer reliable; capture logs with testutil::capture_logs instead"
    );
}

/// Run `f` with a capturing subscriber installed, returning its value and the capture.
pub(crate) fn capture_logs<T>(f: impl FnOnce() -> T) -> (T, LogCapture) {
    use tracing_subscriber::layer::SubscriberExt;

    install_quiet_default();
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let out = tracing::subscriber::with_default(subscriber, f);
    (out, capture)
}

/// Install a capturing subscriber for the rest of the current scope.
///
/// The async counterpart of [`capture_logs`]: an `async` test cannot wrap its
/// awaits in a closure, so it holds this guard instead and reads the capture
/// once the awaited work has run.
pub(crate) fn capture_logs_scoped() -> (LogCapture, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt;

    install_quiet_default();
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let guard = tracing::subscriber::set_default(subscriber);
    (capture, guard)
}

/// [`capture_logs_scoped`], which also calls `act` whenever a line whose whole
/// message is `message` is logged, before the code that logged it goes on.
///
/// A test uses it to change something outside the node in the middle of a call
/// into it, such as whether the next of several sends can go out.
pub(crate) fn capture_logs_acting(
    message: &'static str,
    act: impl Fn() + Send + Sync + 'static,
) -> (LogCapture, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt;

    install_quiet_default();
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::registry()
        .with(capture.clone())
        .with(ActAt { message, act });
    let guard = tracing::subscriber::set_default(subscriber);
    (capture, guard)
}

/// Call `f` with the level, target and message of every line logged for the
/// rest of the current scope, as it is logged and on the thread that logs it.
///
/// For a test that puts the lines in one order with something else it records.
pub(crate) fn on_lines(
    f: impl Fn(tracing::Level, &'static str, String) + Send + Sync + 'static,
) -> tracing::subscriber::DefaultGuard {
    use tracing_subscriber::layer::SubscriberExt;

    install_quiet_default();
    tracing::subscriber::set_default(tracing_subscriber::registry().with(OnLine(f)))
}

/// The layer of [`on_lines`].
struct OnLine<F>(F);

impl<S, F> tracing_subscriber::Layer<S> for OnLine<F>
where
    S: tracing::Subscriber,
    F: Fn(tracing::Level, &'static str, String) + 'static,
{
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let about = event.metadata();
        (self.0)(*about.level(), about.target(), fields.message);
    }
}

/// The layer of [`capture_logs_acting`].
struct ActAt<F> {
    message: &'static str,
    act: F,
}

impl<S: tracing::Subscriber, F: Fn() + 'static> tracing_subscriber::Layer<S> for ActAt<F> {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        if fields.message == self.message {
            (self.act)();
        }
    }
}

/// [`capture_logs_scoped`], capturing only what the `RUST_LOG` value
/// `directives` lets through.
pub(crate) fn capture_logs_filtered(
    directives: &str,
) -> (LogCapture, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt;

    install_quiet_default();
    let filter = tracing_subscriber::EnvFilter::try_new(directives).expect("valid directives");
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::registry()
        .with(filter)
        .with(capture.clone());
    let guard = tracing::subscriber::set_default(subscriber);
    (capture, guard)
}

/// Poll `f` every 10ms until it holds or `limit` elapses.
///
/// Uses tokio's clock, so a test running with paused time advances through
/// the waits instead of sleeping.
pub(crate) async fn wait_until<F: FnMut() -> bool>(mut f: F, limit: std::time::Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if f() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// A task that runs until it is stopped, and calls `then` as it ends.
pub(crate) fn until_stopped<T: Send + 'static>(
    then: impl FnOnce() + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    struct Ends<F: FnOnce()>(Option<F>);
    impl<F: FnOnce()> Drop for Ends<F> {
        fn drop(&mut self) {
            self.0.take().expect("it ends once")();
        }
    }
    let ends = Ends(Some(then));
    tokio::spawn(async move {
        let _ends = ends;
        std::future::pending().await
    })
}

/// A local TCP address whose SYNs go unanswered once filled.
///
/// A listener with a backlog of one whose accept queue is filled: Linux,
/// macOS and Windows drop further SYNs to a listener whose accept queue is
/// full, so a connect to it times out rather than completing or being
/// refused. How many connects the queue takes before it is full differs by
/// kernel (one on Linux, more on macOS), so filling stops at the first
/// connect that times out. The listener and the fillers must be kept alive
/// for as long as that is relied on.
///
/// FreeBSD answers a SYN to a full queue from its syncache and then resets
/// the connection, so its queue never goes silent. There, filling replaces
/// the listener with a socket bound to the same address that does not
/// listen, and the kernel must be set not to reset a SYN to a port nobody
/// listens on: `net.inet.tcp.blackhole=2` and `net.inet.tcp.blackhole_local=1`
/// (root). Those settings also stop every refused connect on the host, so a
/// test that needs one cannot run in the same pass; the FreeBSD package
/// workflow runs the tests that use a filled `Blackhole` in a pass of their
/// own.
pub(crate) struct Blackhole {
    pub(crate) listener: socket2::Socket,
    fillers: Vec<std::net::TcpStream>,
    pub(crate) addr: std::net::SocketAddr,
}

impl Blackhole {
    /// A listener with backlog 1. Not 0: macOS reads a backlog of 0 as the
    /// system default (about 128), so its queue would not fill.
    ///
    /// When `fill` is false the accept queue is left empty, so at least one
    /// connect completes; [`Blackhole::fill`] fills it later.
    pub(crate) fn open(fill: bool) -> Self {
        use socket2::{Domain, Socket, Type};
        let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        let bind: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        listener.bind(&bind.into()).unwrap();
        listener.listen(1).unwrap();
        let addr = listener.local_addr().unwrap().as_socket().unwrap();
        let mut bh = Self {
            listener,
            fillers: Vec::new(),
            addr,
        };
        if fill {
            bh.fill();
        }
        bh
    }

    /// A listener whose SYNs already go unanswered.
    pub(crate) fn silent() -> Self {
        Self::open(true)
    }

    /// Fill the listener's accept queue, stopping at the first connect that
    /// times out, which shows a further connect now times out instead of
    /// completing or being refused.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) fn fill(&mut self) {
        const MAX_FILLERS: usize = 64;
        for _ in 0..=MAX_FILLERS {
            let probe = std::net::TcpStream::connect_timeout(
                &self.addr,
                std::time::Duration::from_millis(200),
            );
            match probe {
                Ok(filler) => self.fillers.push(filler),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return,
                Err(e) => panic!("blackhole is not silent: probe connect returned {e:?}"),
            }
        }
        panic!("blackhole is not silent: {MAX_FILLERS} connects completed");
    }

    /// Accept every filler still queued on the listener, so the address
    /// answers again: the next connect to it, or the next retransmitted SYN
    /// of one already waiting, completes. Returns the accepted far ends,
    /// which the caller keeps alive while it relies on that.
    #[cfg(not(target_os = "freebsd"))]
    pub(crate) fn drain(&mut self) -> Vec<std::net::TcpStream> {
        self.fillers
            .iter()
            .map(|_| std::net::TcpStream::from(self.listener.accept().unwrap().0))
            .collect()
    }

    /// Close the listener and bind a socket that does not listen to the same
    /// address, then check that a connect to it now times out. Connections
    /// the listener already accepted are left as they are.
    #[cfg(target_os = "freebsd")]
    pub(crate) fn fill(&mut self) {
        use socket2::{Domain, Socket, Type};
        let quiet = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        quiet.set_reuse_address(true).unwrap();
        drop(std::mem::replace(&mut self.listener, quiet));
        self.listener.bind(&self.addr.into()).unwrap();
        let probe =
            std::net::TcpStream::connect_timeout(&self.addr, std::time::Duration::from_millis(200));
        match probe {
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
            other => panic!(
                "blackhole is not silent: probe connect returned {other:?}; on FreeBSD \
                 this needs net.inet.tcp.blackhole=2 and net.inet.tcp.blackhole_local=1, \
                 and a test using it belongs in package-freebsd.yml's blackhole pass"
            ),
        }
    }

    /// Start listening on the bound socket, so the address answers again: the
    /// next connect to it, or the next retransmitted SYN of one already
    /// waiting, completes. Nothing was queued, so there are no far ends.
    #[cfg(target_os = "freebsd")]
    pub(crate) fn drain(&mut self) -> Vec<std::net::TcpStream> {
        self.listener.listen(1).unwrap();
        Vec::new()
    }

    /// The address in the transport form.
    pub(crate) fn transport_addr(&self) -> fips_core::transport::TransportAddr {
        fips_core::transport::TransportAddr::from_string(&self.addr.to_string())
    }
}

/// Write `script` to `path` as an executable, from a child process, so a test
/// can run it as a stand-in for a system program.
///
/// Writing it from the test process would leave this process holding a
/// descriptor open for writing to the file. A test on another thread that
/// forks in that moment hands the descriptor to its child, which keeps it
/// until the child execs, and an exec of the script meanwhile fails with
/// `ETXTBSY` ("Text file busy"). Libtest runs tests on many threads and many
/// of them fork. Written from a child, the file is never open for writing in
/// this process, so no fork here can carry such a descriptor.
#[cfg(target_os = "linux")]
pub(crate) fn write_script(path: &std::path::Path, script: &str) {
    use std::io::Write;
    let mut child = std::process::Command::new("sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "writing {} failed: {status}",
        path.display()
    );
}

/// Run a command and panic unless it succeeds.
///
/// For root network-namespace tests, which set up their topology with `ip`
/// and `nft`; a failed step would otherwise leave a test passing against a
/// topology it did not build.
#[cfg(target_os = "linux")]
pub(crate) fn run_ok(cmd: &str, args: &[&str]) {
    let out = std::process::Command::new(cmd).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{cmd} {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Run `f` on a thread that has entered the named network namespace
/// (`/run/netns/<name>`, as `ip netns add` creates it), and return its value.
///
/// Any socket or netlink connection `f` creates belongs to that namespace,
/// and keeps belonging to it after the thread ends, so a socket made here can
/// be handed to the test's own runtime. Code that reads the namespace at the
/// time it runs (a route probe, an interface lookup, a TUN create) must run
/// inside `f`. Needs root.
#[cfg(target_os = "linux")]
pub(crate) fn in_netns<T: Send + 'static>(name: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    use std::os::fd::AsRawFd;
    let path = format!("/run/netns/{name}");
    std::thread::spawn(move || {
        let file = std::fs::File::open(&path).expect("open netns");
        let ret = unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) };
        assert_eq!(ret, 0, "setns: {}", std::io::Error::last_os_error());
        f()
    })
    .join()
    .unwrap()
}

/// A TCP address where every connect fails at once, on every system, whatever else
/// runs: no listener can have port 0, since binding it gives another port.
///
/// The TCP transport reports the failure as a refusal, as it does any error of a
/// connect. Linux does refuse the connection; macOS and Windows reject the address
/// without trying. For a refusal by a port that could be listening, see
/// [`refusing_tcp_port`].
pub(crate) const REFUSED: std::net::SocketAddr = std::net::SocketAddr::V4(
    std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0),
);

/// A loopback TCP address that is free at this moment, for a test that has it bound
/// by what it tests.
///
/// The port may be given to a listener of another test at any time, so a connect to
/// it need not be refused: dial [`REFUSED`] for that.
///
/// The port comes from a socket that is bound and closed without ever
/// listening. Libtest runs tests as threads of one process, and a sibling
/// test that runs a program forks a child holding a copy of every open
/// descriptor until it execs. A held copy of a listener would go on accepting
/// connections until then; a held copy of a socket that never listened accepts
/// nothing.
pub(crate) fn closed_tcp_port() -> std::net::SocketAddr {
    bound_tcp_socket().1
}

/// A TCP socket bound to a loopback port of its own, and its address.
fn bound_tcp_socket() -> (socket2::Socket, std::net::SocketAddr) {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).expect("open a TCP socket");
    socket
        .bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .expect("bind a loopback port");
    let addr = socket.local_addr().expect("bound address");
    (socket, addr.as_socket().expect("an IP address"))
}

/// A loopback TCP address whose port the system refuses connections to for as long
/// as the two sockets beside it are kept. Windows takes about two seconds to say so,
/// because it tries again first.
///
/// The two are the ends of one open connection, and the first of them has the port,
/// so no listener of another test can be given it. A socket that is only bound would
/// keep the port as well, but macOS answers nothing at all there, and a connect waits
/// until its time is over.
pub(crate) fn refusing_tcp_port() -> ([socket2::Socket; 2], std::net::SocketAddr) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen on loopback");
    let (socket, addr) = bound_tcp_socket();
    let to = listener.local_addr().expect("the listener's address");
    socket.connect(&to.into()).expect("open a connection");
    loop {
        // Another test may dial this port, meaning one that was free before.
        let (far, from) = listener.accept().expect("accept the connection");
        if from == addr {
            return ([socket, far.into()], addr);
        }
    }
}

/// A process out of file descriptors, for the tests of the accept loops.
///
/// Lowering the descriptor limit would reach every other test in the process,
/// so a test that does it re-runs itself in a child process of its own first,
/// with [`run_in_child`](shortage::run_in_child).
#[cfg(unix)]
pub(crate) mod shortage {
    use super::capture_logs_scoped;
    use crate::utils::accept::ACCEPT_PAUSE;
    use std::fs::File;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// The variable that tells a re-run of the test binary it is the child.
    const CHILD: &str = "FIPS_TEST_ACCEPT_CHILD";

    /// How long the parent lets the child run.
    const BOUND: Duration = Duration::from_secs(20);

    /// How long [`starve`] keeps the process out of descriptors.
    const SHORTAGE: Duration = Duration::from_millis(1500);

    /// How many connections wait on the listener when the shortage begins: more
    /// than a paused loop uses up on a kernel that drops the connection a failed
    /// accept could not hand over, and more than the attempt bound allows.
    pub(crate) const WAITING: usize = 16;

    /// Re-run this test binary on `test` alone, as the child, and require it to
    /// pass. Returns `false` in the child, which then runs the test body.
    pub(crate) fn run_in_child(test: &str) -> bool {
        if std::env::var(CHILD).is_ok_and(|name| name == test) {
            return false;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture", "--test-threads", "1"])
            .env(CHILD, test)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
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
    pub(crate) fn exhaust() -> Vec<File> {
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
            match File::open("/dev/null") {
                Ok(file) => held.push(file),
                Err(error) if error.raw_os_error() == Some(libc::EMFILE) => return held,
                Err(error) => panic!("filling the descriptor table failed otherwise: {error}"),
            }
        }
    }

    /// Leave [`WAITING`] connections made by `connect` waiting on an accept
    /// loop while the process has no descriptor to give them, and require the
    /// loop to try again at the pause and not at once. Returns the clients,
    /// with descriptors free again.
    ///
    /// The loop must run on this test's own current-thread runtime, and have
    /// bound its listener already. Its attempts are counted by the warnings it
    /// logs, one for each.
    pub(crate) async fn starve<C>(connect: impl Fn() -> C) -> Vec<C> {
        let (logs, _guard) = capture_logs_scoped();
        let clients: Vec<C> = (0..WAITING).map(|_| connect()).collect();
        let filler = exhaust();
        tokio::time::sleep(SHORTAGE).await;
        drop(filler);

        let refused = logs
            .warnings()
            .iter()
            .filter(|line| line.contains("accept"))
            .count();
        assert!(
            refused >= 1,
            "accept never failed, so the shortage was not reached: {:?}",
            logs.lines()
        );
        // One attempt at the start and one per pause, with one to spare.
        let most = 1 + (SHORTAGE.as_millis() / ACCEPT_PAUSE.as_millis()) as usize + 1;
        assert!(WAITING > most);
        assert!(
            refused <= most,
            "{refused} accept attempts failed in {SHORTAGE:?} of shortage, more than {most}"
        );
        clients
    }

    /// A current-thread runtime to run `test` on.
    pub(crate) fn block_on(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime")
            .block_on(test);
    }
}

/// DNS messages written byte by byte, for the screening tests of the `.fips`
/// responder, the gateway resolver and the shared message checks.
///
/// They build the bytes without the message code under test, so a test can
/// send a message that code would refuse to build, and one set serves all
/// three modules instead of a copy in each.
pub(crate) mod dns {
    /// Record type AAAA.
    const TYPE_AAAA: u16 = 28;
    /// Class IN.
    const CLASS_IN: u16 = 1;

    /// `name` in wire form, with a label per dot-separated part.
    pub(crate) fn wire_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.').filter(|l| !l.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// A message: header with `id`, `flags` and the four counts, then `body`.
    pub(crate) fn message(id: u16, flags: u16, counts: [u16; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        for count in counts {
            out.extend_from_slice(&count.to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    /// A question section entry for the wire name `name`.
    pub(crate) fn question(name: &[u8], qtype: u16, qclass: u16) -> Vec<u8> {
        let mut out = name.to_vec();
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&qclass.to_be_bytes());
        out
    }

    /// A one-question message asking for `name`, with no records.
    pub(crate) fn query(id: u16, flags: u16, name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        message(
            id,
            flags,
            [1, 0, 0, 0],
            &question(&wire_name(name), qtype, qclass),
        )
    }

    /// A plain AAAA query for `name`, class IN, no flags.
    pub(crate) fn aaaa_query(id: u16, name: &str) -> Vec<u8> {
        query(id, 0, name, TYPE_AAAA, CLASS_IN)
    }

    /// An AAAA IN query for `name` carrying one EDNS OPT record whose
    /// padding option makes the datagram exactly `total` bytes long.
    pub(crate) fn padded_query(id: u16, name: &str, total: usize) -> Vec<u8> {
        let mut body = question(&wire_name(name), TYPE_AAAA, CLASS_IN);
        // The header, the question, the OPT record's fixed 11 bytes and the
        // padding option's own 4.
        let fixed = 12 + body.len() + 11 + 4;
        let pad = total
            .checked_sub(fixed)
            .expect("total too small for the OPT");
        body.push(0); // root owner
        body.extend_from_slice(&41u16.to_be_bytes()); // OPT
        body.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
        body.extend_from_slice(&0u32.to_be_bytes()); // extended rcode and flags
        body.extend_from_slice(&((4 + pad) as u16).to_be_bytes());
        body.extend_from_slice(&12u16.to_be_bytes()); // padding option
        body.extend_from_slice(&(pad as u16).to_be_bytes());
        body.extend(std::iter::repeat_n(0u8, pad));
        let out = message(id, 0, [1, 0, 0, 1], &body);
        assert_eq!(out.len(), total);
        out
    }

    /// The big-endian `u16` at `offset`.
    pub(crate) fn word(bytes: &[u8], offset: usize) -> u16 {
        u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
    }

    /// The rcode in a reply's header.
    pub(crate) fn rcode(reply: &[u8]) -> u16 {
        word(reply, 2) & 0x000F
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The only use of this `warn!` callsite, so the test below controls
    /// which thread reaches it first.
    fn emit() {
        tracing::warn!("first emitted elsewhere");
    }

    /// A callsite first reached by a thread with no subscriber while a
    /// capture is live must still reach the capture when the capturing thread
    /// emits it.
    ///
    /// tracing-core caches a callsite's interest when it is first used. If
    /// the thread that registers it falls back to no subscriber at all, the
    /// cached interest is `never`, and the capturing thread's event is
    /// dropped before its subscriber sees it. Run alone, this test fails
    /// every time without the quiet global default. In the full suite it
    /// fails only when no other capture is live as it runs, so there it
    /// guards the fix without being certain to catch its removal;
    /// `a_thread_without_a_subscriber_gets_the_quiet_default` is the
    /// deterministic guard.
    #[test]
    fn capture_sees_a_warning_first_emitted_by_a_thread_without_a_subscriber() {
        let ((), logs) = capture_logs(|| {
            std::thread::spawn(emit).join().unwrap();
            emit();
        });
        assert_eq!(logs.warnings().len(), 1, "{:?}", logs.lines());
    }

    /// Once a capture has run, a thread with no subscriber of its own falls
    /// back to the quiet default rather than to no subscriber at all. Fails in
    /// any process, whatever else is running, if both capture helpers stop
    /// installing it.
    #[test]
    fn a_thread_without_a_subscriber_gets_the_quiet_default() {
        let ((), _logs) = capture_logs(|| ());
        assert!(
            other_thread_sees_quiet_default(),
            "capture_logs did not install QuietDefault"
        );
    }

    /// The same for [`capture_logs_scoped`]. Run alone it fails if that
    /// helper stops installing the default; in the full suite any
    /// `capture_logs` call installs it first, so there it cannot tell.
    #[test]
    fn a_thread_without_a_subscriber_gets_the_quiet_default_after_a_scoped_capture() {
        let (_logs, _guard) = capture_logs_scoped();
        assert!(
            other_thread_sees_quiet_default(),
            "capture_logs_scoped did not install QuietDefault"
        );
    }

    /// `line` matches the whole message, not a prefix of a longer one, and
    /// `log_field` matches the whole field name, not the tail of a longer
    /// one.
    #[test]
    fn line_and_log_field_match_whole_messages_and_whole_field_names() {
        let ((), logs) = capture_logs(|| {
            tracing::debug!(
                pending_age_s = 40,
                new_our_index = 7,
                "Resent msg2 for duplicate msg1 (same epoch)"
            );
            tracing::debug!(age_s = 12, our_index = 3, "Resent msg2 for duplicate msg1");
        });
        let short = logs
            .line("Resent msg2 for duplicate msg1")
            .expect("the shorter message is found");
        assert_eq!(log_field(&short, "age_s"), Some("12"), "{short}");
        assert_eq!(log_field(&short, "our_index"), Some("3"), "{short}");

        let long = logs
            .line("Resent msg2 for duplicate msg1 (same epoch)")
            .expect("the longer message is found");
        assert_eq!(log_field(&long, "age_s"), None, "{long}");
        assert_eq!(log_field(&long, "our_index"), None, "{long}");
        assert_eq!(log_field(&long, "pending_age_s"), Some("40"), "{long}");
        assert_eq!(logs.line("Resent msg2 for duplicate"), None);
    }

    /// Whether a fresh thread, with no subscriber of its own, falls back to
    /// [`QuietDefault`].
    fn other_thread_sees_quiet_default() -> bool {
        std::thread::spawn(|| tracing::dispatcher::get_default(|d| d.is::<QuietDefault>()))
            .join()
            .unwrap()
    }
}
