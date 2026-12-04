//! The `subscribe` command: one connection that stays open and streams the
//! node's state, so a client's view stays fresh without polling.
//!
//! A client names topics, each a parameterless read-only query
//! (`peers` is `show_peers`), and reads newline-delimited JSON events: one
//! `update` per topic at once, then an `update` for a topic whenever its
//! `data` has changed, a `heartbeat` when nothing has been sent for
//! `heartbeat_ms`, and an `end` when the node's rx loop stops. An update's
//! `data` is the topic's query reply `data`, so a parser for `show_peers`
//! reads a `peers` event.
//!
//! **What counts as a change.** Some fields change on their own: uptime,
//! ages, traffic counters, rates and round trip measurements. Each topic
//! names those as its volatile fields ([`Topic::volatile`]), and a change in
//! them alone sends nothing; an update that is sent carries them as they are
//! by then. A client may instead select fields per topic: its updates then
//! carry only those, and every change in them counts, volatile or not.
//!
//! **When the stream renders.** The tick publishes the snapshots the queries
//! read, then signals each cell that changed in something other than its
//! volatile fields, and the publish itself ([`super::signal`]). A stream
//! waits on the signals of the cells its topics read ([`Topic::cell`]), not
//! on a timer, so on a node whose visible state holds still no stream
//! renders or wakes, but for its heartbeat. A stream that selected a
//! volatile field waits on every publish instead, since the live counters
//! (the metrics registry, the transports' shared stats) and the time change
//! without any cell changing; such a field is read once per publish. Every
//! topic is rendered from the read handle through [`snapshot_dispatch`], in
//! the connection's own task, and nothing is sent to the rx loop.
//!
//! **Pacing.** `interval_ms` is the shortest spacing between two renders that
//! sent updates. A publish within it is held until it has passed, and the
//! render then reads the latest snapshots, so changes between two renders are
//! coalesced into the latest state. There is no event queue. A client that
//! reads slowly holds back its own stream only: the next render waits until
//! the last write is taken. A write the client does not take within
//! [`WRITE_TIMEOUT`] ends the stream, so a stalled client costs one pending
//! line and the last state sent per topic, not a growing backlog.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::Instant;

use super::protocol::{Request, Response};
use super::read_handle::{ControlReadHandle, snapshot_dispatch};
use super::signal::{Cell, Published};
use super::{ControlMessage, IO_TIMEOUT};

/// The command that opens a stream.
pub(crate) const COMMAND: &str = "subscribe";

/// Streams one control socket serves at once. A `subscribe` past it is
/// refused; the one-shot commands are not counted.
pub(crate) const MAX_SUBSCRIBERS: usize = 16;

/// A topic a client may name: the parameterless query `show_<name>` that
/// [`snapshot_dispatch`] answers off the loop, and the shape of its `data`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Topic {
    /// The topic's name, its query's without `show_`.
    pub(crate) name: &'static str,
    /// The snapshot cell the topic renders from. Its non-volatile data comes
    /// from that cell alone; what else it reads (the node's context, the live
    /// counters, the time) feeds only fields it names volatile.
    pub(crate) cell: Cell,
    /// Every top-level key of the topic's `data`. A field a client selects
    /// must be one of them.
    keys: &'static [&'static str],
    /// The keys whose value is a list of objects, whose elements' keys a
    /// client may select as `list[].key`.
    lists: &'static [&'static str],
    /// The fields that change on their own, ignored when the topic is
    /// compared with no fields selected. A path is a top-level key, then
    /// `.key` into an object or `[].key` into every object of a list.
    volatile: &'static [&'static str],
}

/// The topics a client may name.
pub(crate) const TOPICS: &[Topic] = &[
    Topic {
        name: "status",
        cell: Cell::Stats,
        keys: &[
            "version",
            "npub",
            "node_addr",
            "ipv6_addr",
            "state",
            "is_leaf_only",
            "peer_count",
            "session_count",
            "link_count",
            "transport_count",
            "connection_count",
            "control_socket",
            "pid",
            "exe_path",
            "uptime_secs",
            "estimated_mesh_size",
            "persistent",
            "root",
            "is_root",
            "transport_peer_counts",
            "forwarding",
            "sparklines",
        ],
        lists: &[],
        volatile: &["uptime_secs", "forwarding", "sparklines"],
    },
    Topic {
        name: "peers",
        cell: Cell::Entities,
        keys: &["peers"],
        lists: &["peers"],
        volatile: &[
            "peers[].last_seen_ms",
            "peers[].effective_depth",
            "peers[].stats",
            "peers[].replay_suppressed",
            "peers[].replay_suppressed_total",
            "peers[].consecutive_decrypt_failures",
            "peers[].nostr_traversal.last_observed_skew_ms",
            "peers[].noise",
            "peers[].mmp.srtt_ms",
            "peers[].mmp.loss_rate",
            "peers[].mmp.etx",
            "peers[].mmp.goodput_bps",
            "peers[].mmp.delivery_ratio_forward",
            "peers[].mmp.delivery_ratio_reverse",
            "peers[].mmp.smoothed_loss",
            "peers[].mmp.smoothed_etx",
            "peers[].mmp.lqi",
            "peers[].paths[].last_rtt_ms",
            "peers[].paths[].min_rtt_ms",
            "peers[].paths[].rtt_samples",
            "peers[].paths[].etx",
            "peers[].paths[].score",
        ],
    },
    Topic {
        name: "links",
        cell: Cell::Entities,
        keys: &["links"],
        lists: &["links"],
        volatile: &["links[].stats"],
    },
    Topic {
        name: "sessions",
        cell: Cell::Entities,
        keys: &["sessions"],
        lists: &["sessions"],
        volatile: &[
            "sessions[].last_activity_ms",
            "sessions[].stats",
            "sessions[].coords_warmup_remaining",
            "sessions[].mmp.srtt_ms",
            "sessions[].mmp.loss_rate",
            "sessions[].mmp.etx",
            "sessions[].mmp.goodput_bps",
            "sessions[].mmp.delivery_ratio_forward",
            "sessions[].mmp.delivery_ratio_reverse",
            "sessions[].mmp.smoothed_loss",
            "sessions[].mmp.smoothed_etx",
            "sessions[].mmp.sqi",
        ],
    },
    Topic {
        name: "connections",
        cell: Cell::Entities,
        keys: &["connections"],
        lists: &["connections"],
        volatile: &["connections[].idle_ms"],
    },
    Topic {
        name: "transports",
        cell: Cell::Entities,
        keys: &["transports"],
        lists: &["transports"],
        volatile: &["transports[].stats", "transports[].interface.since_secs"],
    },
    Topic {
        name: "mmp",
        cell: Cell::Entities,
        keys: &["peers", "sessions"],
        lists: &["peers", "sessions"],
        volatile: &[
            "peers[].link_layer.loss_rate",
            "peers[].link_layer.etx",
            "peers[].link_layer.goodput_bps",
            "peers[].link_layer.unsent_frames",
            "peers[].link_layer.smoothed_loss",
            "peers[].link_layer.smoothed_etx",
            "peers[].link_layer.srtt_ms",
            "peers[].link_layer.lqi",
            "peers[].link_layer.rtt_trend",
            "peers[].link_layer.loss_trend",
            "peers[].link_layer.goodput_trend",
            "peers[].link_layer.jitter_trend",
            "peers[].link_layer.delivery_ratio_forward",
            "peers[].link_layer.delivery_ratio_reverse",
            "peers[].link_layer.ecn_ce_count",
            "sessions[].session_layer.loss_rate",
            "sessions[].session_layer.etx",
            "sessions[].session_layer.unsent_frames",
            "sessions[].session_layer.smoothed_loss",
            "sessions[].session_layer.smoothed_etx",
            "sessions[].session_layer.srtt_ms",
            "sessions[].session_layer.sqi",
            "sessions[].session_layer.rtt_trend",
            "sessions[].session_layer.loss_trend",
            "sessions[].session_layer.etx_trend",
        ],
    },
    Topic {
        name: "tree",
        cell: Cell::Routing,
        keys: &[
            "my_node_addr",
            "root",
            "root_npub",
            "is_root",
            "depth",
            "my_coords",
            "parent",
            "parent_display_name",
            "declaration_sequence",
            "declaration_signed",
            "peer_tree_count",
            "peers",
            "stats",
        ],
        lists: &["peers"],
        volatile: &["stats"],
    },
    Topic {
        name: "bloom",
        cell: Cell::Routing,
        keys: &[
            "own_node_addr",
            "is_leaf_only",
            "sequence",
            "leaf_dependent_count",
            "leaf_dependents",
            "peer_filters",
            "uptree_fill_ratio",
            "uptree_estimated_count",
            "stats",
        ],
        lists: &["peer_filters"],
        volatile: &["stats"],
    },
    Topic {
        name: "cache",
        cell: Cell::Routing,
        keys: &[
            "count",
            "max_entries",
            "fill_ratio",
            "default_ttl_ms",
            "expired",
            "avg_age_ms",
            "entries",
        ],
        lists: &["entries"],
        volatile: &["avg_age_ms", "entries[].age_ms", "entries[].last_used_ms"],
    },
    Topic {
        name: "routing",
        cell: Cell::Routing,
        keys: &[
            "coord_cache_entries",
            "identity_cache_entries",
            "pending_lookups",
            "pending_native_destinations",
            "pending_native_datagrams",
            "pending_tun_destinations",
            "pending_tun_packets",
            "recent_requests",
            "retries",
            "forwarding",
            "discovery",
            "lookup",
            "error_signals",
            "congestion",
        ],
        lists: &["pending_lookups", "retries"],
        volatile: &[
            "pending_lookups[].age_ms",
            "recent_requests",
            "forwarding",
            "discovery",
            "lookup",
            "error_signals",
            "congestion",
        ],
    },
    Topic {
        name: "identity_cache",
        cell: Cell::Routing,
        keys: &["entries", "count", "max_entries"],
        lists: &["entries"],
        volatile: &["entries[].last_seen_ms", "entries[].age_ms"],
    },
    Topic {
        name: "acl",
        cell: Cell::Stats,
        keys: &[
            "allow_file",
            "deny_file",
            "enforcement_active",
            "effective_mode",
            "default_decision",
            "allow_all",
            "deny_all",
            "allow_file_entries",
            "deny_file_entries",
            "allow_entries",
            "deny_entries",
        ],
        lists: &[],
        volatile: &[],
    },
    Topic {
        name: "metrics",
        cell: Cell::Stats,
        keys: METRICS_KEYS,
        lists: &[],
        // Every family is counters: the topic sends its first update and
        // then only what a client selects.
        volatile: METRICS_KEYS,
    },
    Topic {
        name: "stats_peers",
        cell: Cell::Stats,
        keys: &["peers", "count"],
        lists: &["peers"],
        volatile: &[
            "peers[].first_seen_secs_ago",
            "peers[].last_contact_secs_ago",
        ],
    },
    Topic {
        name: "native_flows",
        cell: Cell::Native,
        keys: &["flows", "listeners", "stats"],
        lists: &["flows", "listeners"],
        volatile: &["flows[].age_ms", "stats"],
    },
];

/// The counter families `show_metrics` answers, each a top-level key.
const METRICS_KEYS: &[&str] = &[
    "forwarding",
    "discovery",
    "lookup",
    "tree",
    "bloom",
    "congestion",
    "errors",
    "native",
    "dataplane",
    "handshake",
    "session",
    "mmp",
    "transport",
];

/// The shortest spacing between two renders that sent updates, unless the
/// client asks otherwise: the node's tick, which publishes the snapshots.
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

/// One topic of a subscription, and the fields of it the client selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Selection {
    /// The topic.
    topic: &'static Topic,
    /// The selected fields, each a top-level key or `list[].key`, in the
    /// order named; `None` for the whole topic, compared without its
    /// volatile fields.
    fields: Option<Vec<String>>,
}

impl Selection {
    /// The topic's name.
    pub(crate) fn name(&self) -> &'static str {
        self.topic.name
    }

    /// What the stream sends for `data`, and what it compares to decide
    /// whether to send: the selected fields for both, or the whole of
    /// `data` and `data` without its volatile fields.
    fn project(&self, data: Value) -> (Value, Value) {
        match &self.fields {
            Some(fields) => {
                let selected = select(&data, fields);
                (selected.clone(), selected)
            }
            None => {
                let mut compared = data.clone();
                for path in self.topic.volatile {
                    strip(&mut compared, path);
                }
                (data, compared)
            }
        }
    }

    /// Whether a selected field is, holds or lies within a volatile field,
    /// which can change in a publish that changed no cell.
    fn selects_volatile(&self) -> bool {
        let Some(fields) = &self.fields else {
            return false;
        };
        fields.iter().any(|field| {
            self.topic
                .volatile
                .iter()
                .any(|path| within(path, field) || within(field, path))
        })
    }

    /// The topic as the `ok` line grants it: its name, or the name and the
    /// fields selected.
    fn granted(&self) -> Value {
        match &self.fields {
            None => json!(self.topic.name),
            Some(fields) => json!({ "topic": self.topic.name, "fields": fields }),
        }
    }
}

/// A validated `subscribe` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Subscription {
    /// The topics, in the order the client named them, each once.
    topics: Vec<Selection>,
    /// The shortest spacing between two renders that sent updates.
    interval: Duration,
    /// How long the stream stays silent before a heartbeat.
    heartbeat: Duration,
}

/// The refusal of a `topics` member that is neither a name nor a selection.
const NOT_A_TOPIC: &str =
    "'topics' must be a non-empty array of topic names or {\"topic\": name, \"fields\": [...]}";

impl Subscription {
    /// Read a request's `params`: `topics` (required), `interval_ms` and
    /// `heartbeat_ms` (optional). Each `topics` member is a topic name or
    /// `{"topic": name, "fields": [field, ...]}`. Unknown members are
    /// ignored, as for every command. The error is the message to answer
    /// with.
    pub(crate) fn parse(params: Option<&Value>) -> Result<Self, String> {
        let Some(params) = params.and_then(Value::as_object) else {
            return Err(format!("missing params for {COMMAND}"));
        };
        let entries = match params.get("topics") {
            None | Some(Value::Null) => return Err("missing 'topics' parameter".into()),
            Some(Value::Array(entries)) if !entries.is_empty() => entries,
            Some(_) => return Err(NOT_A_TOPIC.into()),
        };
        let mut topics: Vec<Selection> = Vec::with_capacity(entries.len());
        for entry in entries {
            let selection = parse_selection(entry)?;
            if topics.iter().any(|named| named.topic == selection.topic) {
                return Err(format!("topic named twice: {}", selection.topic.name));
            }
            topics.push(selection);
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

    /// The signals the stream waits on: every publish when a selected field
    /// is volatile, otherwise a change in each cell its topics read.
    pub(crate) fn wake(&self, published: &Published) -> Vec<watch::Receiver<u64>> {
        if self.topics.iter().any(Selection::selects_volatile) {
            return vec![published.every()];
        }
        let mut cells: Vec<Cell> = Vec::new();
        for selection in &self.topics {
            if !cells.contains(&selection.topic.cell) {
                cells.push(selection.topic.cell);
            }
        }
        cells
            .into_iter()
            .map(|cell| published.changed(cell))
            .collect()
    }

    /// The `data` of the `ok` line that opens the stream: what was granted.
    fn granted(&self) -> Value {
        let topics: Vec<Value> = self.topics.iter().map(Selection::granted).collect();
        json!({
            "topics": topics,
            "interval_ms": self.interval.as_millis() as u64,
            "heartbeat_ms": self.heartbeat.as_millis() as u64,
        })
    }
}

/// Read one `topics` member: a name, or a name and the fields to select.
fn parse_selection(entry: &Value) -> Result<Selection, String> {
    let (name, fields) = match entry {
        Value::String(name) => (name.as_str(), None),
        Value::Object(selection) => {
            let Some(name) = selection.get("topic").and_then(Value::as_str) else {
                return Err(NOT_A_TOPIC.into());
            };
            (name, selection.get("fields").filter(|f| !f.is_null()))
        }
        _ => return Err(NOT_A_TOPIC.into()),
    };
    let Some(topic) = TOPICS.iter().find(|topic| topic.name == name) else {
        let names: Vec<&str> = TOPICS.iter().map(|topic| topic.name).collect();
        return Err(format!(
            "unknown topic: {name} (topics: {})",
            names.join(", ")
        ));
    };
    let fields = fields
        .map(|fields| parse_fields(topic, fields))
        .transpose()?;
    Ok(Selection { topic, fields })
}

/// Read a topic's `fields`: a non-empty array of its top-level keys and
/// `list[].key` paths, each once. A list's element keys are not checked, as
/// a row carries some only when they are set; one no row has selects
/// nothing.
fn parse_fields(topic: &Topic, fields: &Value) -> Result<Vec<String>, String> {
    let not_fields = format!(
        "'fields' of {} must be a non-empty array of field names",
        topic.name
    );
    let Some(fields) = fields.as_array().filter(|fields| !fields.is_empty()) else {
        return Err(not_fields);
    };
    let mut parsed: Vec<String> = Vec::with_capacity(fields.len());
    for field in fields {
        let Some(field) = field.as_str() else {
            return Err(not_fields);
        };
        let known = match field.split_once("[].") {
            None => topic.keys.contains(&field),
            Some((list, key)) => {
                topic.lists.contains(&list) && !key.is_empty() && !key.contains(['.', '['])
            }
        };
        if !known {
            let mut offered: Vec<String> = topic.keys.iter().map(|k| k.to_string()).collect();
            offered.extend(topic.lists.iter().map(|list| format!("{list}[].<key>")));
            return Err(format!(
                "unknown field for {}: {field} (fields: {})",
                topic.name,
                offered.join(", ")
            ));
        }
        if parsed.iter().any(|named| named == field) {
            return Err(format!("field named twice for {}: {field}", topic.name));
        }
        parsed.push(field.to_string());
    }
    Ok(parsed)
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

/// The `fields` of `data`: each top-level key named, and for `list[].key`
/// the list with only `key` kept in each of its elements. A list named
/// whole as well is sent whole.
fn select(data: &Value, fields: &[String]) -> Value {
    let Value::Object(data) = data else {
        return data.clone();
    };
    let mut selected = Map::new();
    for field in fields {
        match field.split_once("[].") {
            None => {
                if let Some(value) = data.get(field) {
                    selected.insert(field.clone(), value.clone());
                }
            }
            Some((list, key)) => {
                if fields.iter().any(|whole| whole == list) {
                    continue;
                }
                let Some(Value::Array(rows)) = data.get(list) else {
                    continue;
                };
                let kept = selected
                    .entry(list)
                    .or_insert_with(|| Value::Array(vec![Value::Object(Map::new()); rows.len()]));
                let Value::Array(kept) = kept else {
                    continue;
                };
                for (row, kept) in rows.iter().zip(kept.iter_mut()) {
                    if let (Some(value), Value::Object(kept)) = (row.get(key), kept) {
                        kept.insert(key.to_string(), value.clone());
                    }
                }
            }
        }
    }
    Value::Object(selected)
}

/// Whether the field at `path` is `field` or lies within it.
fn within(path: &str, field: &str) -> bool {
    path.strip_prefix(field)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '[']))
}

/// Remove the field at `path` from `value`: a key, then `.key` into an
/// object or `[].key` into every object of a list. A path that names
/// nothing removes nothing.
fn strip(value: &mut Value, path: &str) {
    let (head, rest) = match path.find(['.', '[']) {
        Some(at) => path.split_at(at),
        None => (path, ""),
    };
    let Value::Object(map) = value else {
        return;
    };
    if rest.is_empty() {
        map.remove(head);
        return;
    }
    let Some(inner) = map.get_mut(head) else {
        return;
    };
    if let Some(rest) = rest.strip_prefix("[].") {
        if let Value::Array(rows) = inner {
            for row in rows {
                strip(row, rest);
            }
        }
    } else if let Some(rest) = rest.strip_prefix('.') {
        strip(inner, rest);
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
        subscription.wake(handle.published()),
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
/// `render` once at the start and then after a change any of `wake` sees,
/// until `closed` resolves or a write is not taken in time.
///
/// Every line carries `seq`, which starts at 1 and grows by one per line.
/// The first render sends every topic; later ones send the topics whose
/// compared data (see [`Selection::project`]) changed since it was last
/// sent. A render that sent anything holds the next one back for the
/// subscription's interval.
pub(crate) async fn stream<W, F, S>(
    writer: &mut W,
    subscription: &Subscription,
    mut render: F,
    mut wake: Vec<watch::Receiver<u64>>,
    closed: S,
) -> End
where
    W: AsyncWrite + Unpin,
    F: FnMut(&'static str) -> Value,
    S: Future<Output = ()>,
{
    tokio::pin!(closed);
    let mut seq: u64 = 0;
    // The serialized compared data last sent per topic, in `topics` order.
    let mut sent: Vec<Option<String>> = vec![None; subscription.topics.len()];
    // Whether there is something to render: at the start, and after each
    // publish until the render that reads it.
    let mut due = true;
    // The publisher is the node, which holds every signal; when it is gone
    // nothing more is published.
    let mut publisher = true;
    // The earliest the next render may run.
    let mut next_render = Instant::now();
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
            () = tokio::time::sleep_until(next_render), if due => {
                due = false;
                // This render reads every publish so far, including any held
                // back by the interval; only a later one makes the next due.
                for signal in &mut wake {
                    signal.borrow_and_update();
                }
                let mut wrote = false;
                for (selection, last) in subscription.topics.iter().zip(sent.iter_mut()) {
                    let topic = selection.name();
                    let (data, compared) = selection.project(render(topic));
                    let compared = compared.to_string();
                    if last.as_deref() == Some(compared.as_str()) {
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
                    *last = Some(compared);
                    wrote = true;
                }
                if wrote {
                    next_render = Instant::now() + subscription.interval;
                    quiet_until = Instant::now() + subscription.heartbeat;
                }
            }
            changed = any_changed(&mut wake), if publisher && !due => {
                if changed {
                    due = true;
                } else {
                    publisher = false;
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

/// Wait until any of `signals` sees a change. Returns `false` when a signal's
/// sender is gone, which the node drops with all of them.
async fn any_changed(signals: &mut [watch::Receiver<u64>]) -> bool {
    let waits = signals.iter_mut().map(|signal| Box::pin(signal.changed()));
    let (changed, _, _) = futures::future::select_all(waits).await;
    changed.is_ok()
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
