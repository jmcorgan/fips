//! The `subscribe` command: one connection that stays open and streams the
//! node's state, so a client's view stays fresh without polling.
//!
//! A client names topics, each a parameterless read-only query
//! (`peers` is `show_peers`), and reads newline-delimited JSON events: one
//! `update` per topic at once, then an `update` for a topic whenever its
//! `data` differs from the last one sent, a `heartbeat` when nothing has been
//! sent for `heartbeat_ms`, and an `end` when the node's rx loop stops. An
//! update's `data` is the topic's query reply `data`, byte for byte, so a
//! parser for `show_peers` reads a `peers` event.
//!
//! Rendering takes the same off-loop path as the queries: every topic is
//! rendered from the [`ControlReadHandle`] through [`snapshot_dispatch`], in
//! the connection's own task, and nothing is sent to the rx loop.
//!
//! There is no event queue. Each `interval_ms` the stream renders every topic
//! and writes the ones that changed, so changes between two renders are
//! coalesced into the latest state and a topic is sent at most once per
//! interval. A client that reads slowly holds back its own stream only: the
//! next render waits until the last write is taken, and then sends the state
//! as it is by then. A write the client does not take within
//! [`WRITE_TIMEOUT`] ends the stream, so a stalled client costs one pending
//! line and the last line sent per topic, not a growing backlog.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{Instant, MissedTickBehavior};

use super::protocol::{Request, Response};
use super::read_handle::{ControlReadHandle, snapshot_dispatch};
use super::{ControlMessage, IO_TIMEOUT};

/// The command that opens a stream.
pub(crate) const COMMAND: &str = "subscribe";

/// Streams one control socket serves at once. A `subscribe` past it is
/// refused; the one-shot commands are not counted.
pub(crate) const MAX_SUBSCRIBERS: usize = 16;

/// The topics a client may name, each the parameterless query
/// `show_<topic>` that [`snapshot_dispatch`] answers off the loop.
pub(crate) const TOPICS: &[&str] = &[
    "status",
    "peers",
    "links",
    "sessions",
    "connections",
    "transports",
    "mmp",
    "tree",
    "bloom",
    "cache",
    "routing",
    "identity_cache",
    "acl",
    "metrics",
    "stats_peers",
    "native_flows",
];

/// How often the topics are rendered and compared, unless the client asks
/// otherwise: the node's tick, which publishes the snapshots.
pub(crate) const DEFAULT_INTERVAL_MS: u64 = 1_000;
/// The shortest interval a client may ask for.
pub(crate) const MIN_INTERVAL_MS: u64 = 250;
/// The longest interval a client may ask for.
pub(crate) const MAX_INTERVAL_MS: u64 = 60_000;

/// How long a stream stays silent before it sends a heartbeat, unless the
/// client asks otherwise.
pub(crate) const DEFAULT_HEARTBEAT_MS: u64 = 15_000;
/// The shortest heartbeat a client may ask for.
pub(crate) const MIN_HEARTBEAT_MS: u64 = 1_000;
/// The longest heartbeat a client may ask for.
pub(crate) const MAX_HEARTBEAT_MS: u64 = 300_000;

/// How long one line may wait for the client to take it before the stream
/// ends: the socket's I/O timeout.
const WRITE_TIMEOUT: Duration = IO_TIMEOUT;

/// The streams a control socket is serving, counted against
/// [`MAX_SUBSCRIBERS`]. Cloned into every connection.
#[derive(Clone)]
pub(crate) struct Subscribers {
    /// One permit per stream that may run; a stream holds one while it runs.
    slots: Arc<Semaphore>,
    /// The number of permits, for the refusal message.
    max: usize,
}

impl Subscribers {
    /// Room for `max` streams at once.
    pub(crate) fn new(max: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(max)),
            max,
        }
    }
}

/// A validated `subscribe` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Subscription {
    /// The topics, in the order the client named them, each once.
    topics: Vec<&'static str>,
    /// How often the topics are rendered and compared.
    interval: Duration,
    /// How long the stream stays silent before a heartbeat.
    heartbeat: Duration,
}

impl Subscription {
    /// Read a request's `params`: `topics` (required), `interval_ms` and
    /// `heartbeat_ms` (optional). Unknown members are ignored, as for every
    /// command. The error is the message to answer with.
    pub(crate) fn parse(params: Option<&Value>) -> Result<Self, String> {
        let Some(params) = params.and_then(Value::as_object) else {
            return Err(format!("missing params for {COMMAND}"));
        };
        let names = match params.get("topics") {
            None | Some(Value::Null) => return Err("missing 'topics' parameter".into()),
            Some(Value::Array(names)) if !names.is_empty() => names,
            Some(_) => return Err("'topics' must be a non-empty array of topic names".into()),
        };
        let mut topics = Vec::with_capacity(names.len());
        for name in names {
            let Some(name) = name.as_str() else {
                return Err("'topics' must be a non-empty array of topic names".into());
            };
            let Some(topic) = TOPICS.iter().copied().find(|topic| *topic == name) else {
                return Err(format!(
                    "unknown topic: {name} (topics: {})",
                    TOPICS.join(", ")
                ));
            };
            if topics.contains(&topic) {
                return Err(format!("topic named twice: {name}"));
            }
            topics.push(topic);
        }
        let interval = bounded(
            params,
            "interval_ms",
            DEFAULT_INTERVAL_MS,
            MIN_INTERVAL_MS,
            MAX_INTERVAL_MS,
        )?;
        let heartbeat = bounded(
            params,
            "heartbeat_ms",
            DEFAULT_HEARTBEAT_MS,
            MIN_HEARTBEAT_MS,
            MAX_HEARTBEAT_MS,
        )?;
        if heartbeat < interval {
            return Err(format!(
                "'heartbeat_ms' ({heartbeat}) must not be below 'interval_ms' ({interval})"
            ));
        }
        Ok(Self {
            topics,
            interval: Duration::from_millis(interval),
            heartbeat: Duration::from_millis(heartbeat),
        })
    }

    /// The `data` of the `ok` line that opens the stream: what was granted.
    fn granted(&self) -> Value {
        json!({
            "topics": self.topics,
            "interval_ms": self.interval.as_millis() as u64,
            "heartbeat_ms": self.heartbeat.as_millis() as u64,
        })
    }
}

/// Read an optional millisecond parameter, refusing one outside `min..=max`.
fn bounded(
    params: &Map<String, Value>,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => value
            .as_u64()
            .filter(|ms| (min..=max).contains(ms))
            .ok_or_else(|| format!("'{key}' must be an integer from {min} to {max}")),
    }
}

/// Why a stream ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// The node's rx loop stopped; the stream sent `end` and closed.
    Shutdown,
    /// A line could not be written within [`WRITE_TIMEOUT`]: the client went
    /// away or stopped reading.
    Disconnected,
}

/// Render one topic's `data` from the snapshots, as its query answers it.
pub(crate) fn render(handle: &ControlReadHandle, topic: &str) -> Value {
    let request = Request {
        command: format!("show_{topic}"),
        params: None,
    };
    snapshot_dispatch(&request, handle)
        .and_then(|response| response.data)
        .unwrap_or(Value::Null)
}

/// Answer a `subscribe` request on the node's control socket: refuse it with
/// one error line, or write an `ok` line and stream until the rx loop stops
/// (`control_tx` closes) or the client goes away. Returns whether the
/// connection ended with every line written.
pub(crate) async fn serve<W>(
    writer: &mut W,
    params: Option<&Value>,
    handle: &ControlReadHandle,
    subscribers: &Subscribers,
    control_tx: &mpsc::Sender<ControlMessage>,
) -> bool
where
    W: AsyncWrite + Unpin,
{
    let subscription = match Subscription::parse(params) {
        Ok(subscription) => subscription,
        Err(message) => return respond(writer, &Response::error(message)).await,
    };
    if control_tx.is_closed() {
        return respond(writer, &Response::error("node shutting down")).await;
    }
    let Ok(_permit) = subscribers.slots.clone().try_acquire_owned() else {
        let message = format!("too many subscribers (at most {})", subscribers.max);
        return respond(writer, &Response::error(message)).await;
    };
    let Ok(granted) = serde_json::to_string(&Response::ok(subscription.granted())) else {
        return false;
    };
    if !write_line(writer, &granted).await {
        return false;
    }
    let end = stream(
        writer,
        &subscription,
        |topic| render(handle, topic),
        control_tx.closed(),
    )
    .await;
    end == End::Shutdown
}

/// Write one response line and close, as every one-shot command does.
async fn respond<W>(writer: &mut W, response: &Response) -> bool
where
    W: AsyncWrite + Unpin,
{
    super::write_response(writer, response)
        .await
        .unwrap_or(false)
}

/// Stream `subscription`'s events to `writer`, rendering each topic with
/// `render`, until `closed` resolves or a write is not taken in time.
///
/// Every line carries `seq`, which starts at 1 and grows by one per line.
/// The first render sends every topic; later ones send the topics whose
/// serialized `data` changed since it was last sent.
pub(crate) async fn stream<W, F, S>(
    writer: &mut W,
    subscription: &Subscription,
    mut render: F,
    closed: S,
) -> End
where
    W: AsyncWrite + Unpin,
    F: FnMut(&'static str) -> Value,
    S: Future<Output = ()>,
{
    tokio::pin!(closed);
    let mut seq: u64 = 0;
    // The serialized `data` last sent per topic, in `topics` order.
    let mut sent: Vec<Option<String>> = vec![None; subscription.topics.len()];
    let mut renders = tokio::time::interval(subscription.interval);
    renders.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut quiet_until = Instant::now() + subscription.heartbeat;

    loop {
        tokio::select! {
            biased;
            () = &mut closed => {
                seq += 1;
                let line = json!({ "event": "end", "seq": seq, "reason": "node shutting down" });
                if write_line(writer, &line.to_string()).await {
                    let _ = tokio::time::timeout(WRITE_TIMEOUT, writer.shutdown()).await;
                }
                return End::Shutdown;
            }
            _ = renders.tick() => {
                for (&topic, last) in subscription.topics.iter().zip(sent.iter_mut()) {
                    let data = render(topic).to_string();
                    if last.as_deref() == Some(data.as_str()) {
                        continue;
                    }
                    seq += 1;
                    // Topic names are plain identifiers, so they need no escaping.
                    let line = format!(
                        r#"{{"event":"update","seq":{seq},"topic":"{topic}","data":{data}}}"#
                    );
                    if !write_line(writer, &line).await {
                        return End::Disconnected;
                    }
                    *last = Some(data);
                    quiet_until = Instant::now() + subscription.heartbeat;
                }
            }
            () = tokio::time::sleep_until(quiet_until) => {
                seq += 1;
                let line = json!({ "event": "heartbeat", "seq": seq });
                if !write_line(writer, &line.to_string()).await {
                    return End::Disconnected;
                }
                quiet_until = Instant::now() + subscription.heartbeat;
            }
        }
    }
}

/// Write one line within [`WRITE_TIMEOUT`]. Returns whether it was written.
async fn write_line<W>(writer: &mut W, line: &str) -> bool
where
    W: AsyncWrite + Unpin,
{
    let mut bytes = Vec::with_capacity(line.len() + 1);
    bytes.extend_from_slice(line.as_bytes());
    bytes.push(b'\n');
    let written = tokio::time::timeout(WRITE_TIMEOUT, async {
        writer.write_all(&bytes).await?;
        writer.flush().await
    })
    .await;
    matches!(written, Ok(Ok(())))
}

#[cfg(test)]
#[path = "tests/subscribe.rs"]
mod tests;
