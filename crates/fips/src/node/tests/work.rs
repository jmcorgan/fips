//! Tests for `../work.rs`: the order effects run in, where each answer goes,
//! and that an event leaves the queue as it found it, however it ends.
//!
//! The shell here is a toy with two owners, which writes down what it does.
//! Every line of its log is `out <name>` when an effect starts, `end <name>`
//! when it is done, and `<owner> <name>: <answer>` when the answer reaches
//! the owner that asked.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use super::*;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Owner {
    A,
    B,
}

/// What carrying an effect out does.
#[derive(Clone, Debug, PartialEq)]
enum Do {
    /// Waits once, then is done.
    Yield,
    /// A send, with the verdict it gets.
    Send(bool),
    /// A count of something, with what it comes to.
    Count(usize),
    /// Finds its subject gone and returns before it has waited.
    Gone,
    /// Raises an event that asks for these.
    Raise(Vec<Toy>),
    /// Raises an event that asks for these, and gives it up at its first wait.
    GiveUp(Vec<Toy>),
    /// Never finishes.
    Hang,
    /// Panics.
    Panic,
}

#[derive(Clone, Debug, PartialEq)]
struct Toy {
    owner: Owner,
    name: &'static str,
    what: Do,
}

impl Effect for Toy {
    type Asker = (Owner, &'static str);

    fn asker(&self) -> Self::Asker {
        (self.owner, self.name)
    }
}

enum Answer {
    Done,
    Sent(bool),
    Count(usize),
}

struct ToyShell {
    work: Work<Toy>,
    /// What an owner asks for when the effect of this name is answered.
    then: HashMap<&'static str, Vec<Toy>>,
    log: Vec<String>,
}

impl ToyShell {
    fn new(then: impl IntoIterator<Item = (&'static str, Vec<Toy>)>) -> Self {
        Self {
            work: Work::new(),
            then: then.into_iter().collect(),
            log: Vec::new(),
        }
    }

    /// Items in the queue.
    fn left(&self) -> usize {
        self.work.items.len()
    }

    /// Run an event that asks for `effects`, check that it leaves the queue
    /// empty, and return what it did.
    async fn event(&mut self, effects: Vec<Toy>) -> Vec<String> {
        run(self, effects).await;
        assert_eq!(self.left(), 0, "defect: an event left items in the queue");
        std::mem::take(&mut self.log)
    }

    /// Run an event that asks for `effects` until it hangs, then drop it, and
    /// return what it did.
    fn dropped(&mut self, effects: Vec<Toy>) -> Vec<String> {
        let mut event = Box::pin(run(self, effects));
        let polled = event.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        assert_eq!(polled, Poll::Pending, "precondition: the event hangs");
        drop(event);
        std::mem::take(&mut self.log)
    }
}

impl Shell for ToyShell {
    type Effect = Toy;
    type Answer = Answer;

    fn work(&mut self) -> &mut Work<Toy> {
        &mut self.work
    }

    async fn carry_out(&mut self, effect: Toy) -> Answer {
        let name = effect.name;
        self.log.push(format!("out {name}"));
        let answer = match effect.what {
            Do::Yield => {
                tokio::task::yield_now().await;
                Answer::Done
            }
            Do::Send(taken) => {
                tokio::task::yield_now().await;
                Answer::Sent(taken)
            }
            Do::Count(n) => Answer::Count(n),
            Do::Gone => return Answer::Done,
            Do::Raise(effects) => {
                run(self, effects).await;
                Answer::Done
            }
            Do::GiveUp(effects) => {
                let mut event = Box::pin(run(self, effects));
                let polled = event.as_mut().poll(&mut Context::from_waker(Waker::noop()));
                assert_eq!(polled, Poll::Pending, "precondition: the event waits");
                Answer::Done
            }
            Do::Hang => std::future::pending().await,
            Do::Panic => panic!("planted"),
        };
        self.log.push(format!("end {name}"));
        answer
    }

    fn answered(&mut self, (owner, name): (Owner, &'static str), answer: Answer) -> Vec<Toy> {
        let said = match answer {
            Answer::Done => "done".to_string(),
            Answer::Sent(taken) => format!("sent {taken}"),
            Answer::Count(n) => format!("count {n}"),
        };
        self.log.push(format!("{owner:?} {name}: {said}"));
        self.then.remove(name).unwrap_or_default()
    }
}

/// `owner` asks for `what`, under `name`.
fn ask(owner: Owner, name: &'static str, what: Do) -> Toy {
    Toy { owner, name, what }
}

/// The lines of one effect of owner A that waits once and is done.
fn whole(name: &str) -> [String; 3] {
    [
        format!("out {name}"),
        format!("end {name}"),
        format!("A {name}: done"),
    ]
}

use Owner::{A, B};

#[tokio::test]
async fn effects_run_one_at_a_time_in_the_order_asked() {
    let mut shell = ToyShell::new([]);
    let done = shell
        .event(vec![
            ask(A, "1", Do::Yield),
            ask(A, "2", Do::Yield),
            ask(A, "3", Do::Yield),
        ])
        .await;
    assert_eq!(
        done,
        [whole("1"), whole("2"), whole("3")].concat(),
        "defect: the order of three effects"
    );
}

#[tokio::test]
async fn what_an_answer_leads_to_runs_before_the_effects_already_waiting() {
    let mut shell = ToyShell::new([
        (
            "1",
            vec![ask(A, "1.1", Do::Yield), ask(A, "1.2", Do::Yield)],
        ),
        ("1.1", vec![ask(A, "1.1.1", Do::Yield)]),
    ]);
    let done = shell
        .event(vec![ask(A, "1", Do::Yield), ask(A, "2", Do::Yield)])
        .await;
    assert_eq!(
        done,
        [
            whole("1"),
            whole("1.1"),
            whole("1.1.1"),
            whole("1.2"),
            whole("2")
        ]
        .concat(),
        "defect: the order of effects that follow from an answer"
    );
}

#[tokio::test]
async fn a_send_verdict_and_a_count_each_reach_the_owner_that_asked_before_the_next_effect() {
    let mut shell = ToyShell::new([
        ("send", vec![ask(A, "resend", Do::Send(true))]),
        ("count", vec![ask(B, "recount", Do::Count(4))]),
    ]);
    let done = shell
        .event(vec![
            ask(A, "send", Do::Send(false)),
            ask(B, "count", Do::Count(3)),
            ask(A, "last", Do::Yield),
        ])
        .await;
    assert_eq!(
        done,
        [
            "out send",
            "end send",
            "A send: sent false",
            "out resend",
            "end resend",
            "A resend: sent true",
            "out count",
            "end count",
            "B count: count 3",
            "out recount",
            "end recount",
            "B recount: count 4",
            "out last",
            "end last",
            "A last: done",
        ],
        "defect: where the answers went, and when"
    );
}

#[tokio::test]
async fn an_event_raised_by_an_effect_is_finished_before_that_effect_is_answered() {
    let inner = vec![
        ask(B, "in 1", Do::Send(true)),
        ask(B, "in 2", Do::Raise(vec![ask(A, "deep", Do::Count(1))])),
    ];
    let mut shell = ToyShell::new([("in 1", vec![ask(B, "in 1.1", Do::Count(2))])]);
    let done = shell
        .event(vec![
            ask(A, "1", Do::Raise(inner)),
            ask(A, "2", Do::Count(5)),
        ])
        .await;
    assert_eq!(
        done,
        [
            "out 1",
            "out in 1",
            "end in 1",
            "B in 1: sent true",
            "out in 1.1",
            "end in 1.1",
            "B in 1.1: count 2",
            "out in 2",
            "out deep",
            "end deep",
            "A deep: count 1",
            "end in 2",
            "B in 2: done",
            "end 1",
            "A 1: done",
            "out 2",
            "end 2",
            "A 2: count 5",
        ],
        "defect: the order of a nested event"
    );
}

#[tokio::test]
async fn an_event_that_asks_for_nothing_runs_nothing_even_when_it_is_nested() {
    let mut shell = ToyShell::new([]);
    assert_eq!(
        shell.event(Vec::new()).await,
        Vec::<String>::new(),
        "defect: an event with no effects did something"
    );

    let done = shell
        .event(vec![
            ask(A, "1", Do::Raise(Vec::new())),
            ask(A, "2", Do::Yield),
        ])
        .await;
    assert_eq!(
        done,
        [whole("1"), whole("2")].concat(),
        "defect: a nested event with no effects ran those of the event around it"
    );
}

#[tokio::test]
async fn an_effect_that_returns_early_is_answered_and_the_rest_still_run() {
    let mut shell = ToyShell::new([("1", vec![ask(A, "1.1", Do::Yield)])]);
    let done = shell
        .event(vec![ask(A, "1", Do::Gone), ask(A, "2", Do::Yield)])
        .await;
    let mut want = vec!["out 1".to_string(), "A 1: done".to_string()];
    want.extend([whole("1.1"), whole("2")].concat());
    assert_eq!(done, want, "defect: an effect that returned early");
}

#[tokio::test]
async fn an_event_dropped_at_an_await_leaves_an_empty_queue_and_none_of_it_runs_later() {
    let mut shell = ToyShell::new([]);
    let done = shell.dropped(vec![ask(A, "1", Do::Hang), ask(A, "2", Do::Yield)]);
    assert_eq!(done, ["out 1"], "precondition: dropped in its first effect");
    assert_eq!(shell.left(), 0, "defect: a dropped event left items behind");

    // The same with the wait two events down, and effects waiting in each.
    let deep = vec![ask(B, "deep", Do::Hang), ask(B, "deep 2", Do::Yield)];
    let inner = vec![ask(B, "in", Do::Raise(deep)), ask(B, "in 2", Do::Yield)];
    let done = shell.dropped(vec![ask(A, "1", Do::Raise(inner)), ask(A, "2", Do::Yield)]);
    assert_eq!(
        done,
        ["out 1", "out in", "out deep"],
        "precondition: dropped in the innermost event"
    );
    assert_eq!(
        shell.left(),
        0,
        "defect: a dropped nest of events left items behind"
    );

    assert_eq!(
        shell.event(vec![ask(A, "3", Do::Yield)]).await,
        whole("3"),
        "defect: the event after a dropped one"
    );
}

#[tokio::test]
async fn a_nested_event_given_up_takes_only_its_own_effects_with_it() {
    let inner = vec![ask(B, "in", Do::Yield), ask(B, "in 2", Do::Yield)];
    let mut shell = ToyShell::new([]);
    let done = shell
        .event(vec![ask(A, "1", Do::GiveUp(inner)), ask(A, "2", Do::Yield)])
        .await;
    let mut want = vec!["out 1".to_string(), "out in".to_string()];
    want.extend(whole("1")[1..].iter().cloned());
    want.extend(whole("2"));
    assert_eq!(
        done, want,
        "defect: the event around a nested one that was given up"
    );
}

#[tokio::test]
async fn a_panic_in_an_effect_leaves_an_empty_queue() {
    let shell = Arc::new(Mutex::new(Some(ToyShell::new([]))));
    let held = shell.clone();
    let task = tokio::spawn(async move {
        // Put back as the task unwinds, for the test to look at.
        struct Back(Option<ToyShell>, Arc<Mutex<Option<ToyShell>>>);
        impl Drop for Back {
            fn drop(&mut self) {
                *self.1.lock().unwrap() = self.0.take();
            }
        }
        let shell = held.lock().unwrap().take();
        let mut back = Back(shell, held);
        let effects = vec![ask(A, "1", Do::Panic), ask(A, "2", Do::Yield)];
        run(back.0.as_mut().unwrap(), effects).await;
    });
    assert!(
        task.await.unwrap_err().is_panic(),
        "precondition: the effect panics"
    );
    let shell = shell.lock().unwrap().take().unwrap();
    assert_eq!(shell.log, ["out 1"], "precondition: one effect started");
    assert_eq!(shell.left(), 0, "defect: a panic left items behind");
}

#[tokio::test]
async fn an_event_leaked_in_an_effect_leaves_its_list_which_no_later_event_runs() {
    let mut shell = ToyShell::new([]);
    let mut event = Box::pin(run(
        &mut shell,
        vec![ask(A, "1", Do::Hang), ask(A, "2", Do::Yield)],
    ));
    let polled = event.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert_eq!(polled, Poll::Pending, "precondition: the event hangs");
    std::mem::forget(event);
    shell.log.clear();
    let left = shell.left();
    assert_eq!(
        left, 2,
        "the limit: a leaked event leaves its open effect and the one waiting"
    );

    run(&mut shell, vec![ask(A, "3", Do::Yield)]).await;
    assert_eq!(
        shell.log,
        whole("3"),
        "defect: a later event ran a leaked one's effects"
    );
    assert_eq!(
        shell.left(),
        left,
        "defect: a later event changed what a leaked one left"
    );
}

/// Fails to compile if `$t` is [`Plain`]: then both impls below fit it and
/// the call is ambiguous.
macro_rules! not_plain {
    ($($t:ty),* $(,)?) => {$(
        const _: fn() = || {
            trait Other<X> {
                fn found() {}
            }
            impl<T: ?Sized> Other<()> for T {}
            struct IsPlain;
            impl<T: Plain> Other<IsPlain> for T {}
            <$t as Other<_>>::found();
        };
    )*};
}

not_plain!(
    tokio::sync::mpsc::Sender<u8>,
    tokio::sync::mpsc::UnboundedSender<u8>,
    tokio::sync::oneshot::Sender<u8>,
    std::sync::mpsc::Sender<u8>,
    tokio::task::JoinHandle<()>,
    Box<dyn Fn() + Send + Sync>,
    Arc<Mutex<u8>>,
    Arc<std::sync::atomic::AtomicU64>,
    Arc<tokio::net::UdpSocket>,
    crate::transport::TransportHandle,
    &'static mut u8,
    std::rc::Rc<u8>,
);

/// Compiles only if the bytes, addresses and names an effect carries are
/// [`Plain`].
#[allow(dead_code)]
fn plain() {
    fn is<T: Plain>() {}
    is::<Arc<[u8]>>();
    is::<Vec<u8>>();
    is::<String>();
    is::<fips_core::identity::NodeAddr>();
    is::<fips_core::proto::stp::TreeCoordinate>();
    is::<crate::time::HostInstant>();
}
