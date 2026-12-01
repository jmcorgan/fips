//! How `fipstop` reads the IPv6 adapter's socket beside the control socket
//! it was given, and how a selection and its detail follow their entry
//! across refreshes that reorder, insert or remove rows, against fake
//! sockets in a temporary directory. Unix only: the fakes are Unix domain
//! sockets.
#![cfg(unix)]

use super::*;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

/// A runtime like the one `main` builds, on which the fakes run while
/// `fetch_data` blocks on it.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// A fake socket at `path` that counts the connections it accepts and
/// answers each request with the `data` that `replies` holds under its
/// command, or with an error for a command it does not hold. A command held
/// as `null` is closed without an answer, and with no `replies` every
/// connection is.
fn fake(rt: &tokio::runtime::Runtime, path: &Path, replies: Option<Value>) -> Arc<AtomicUsize> {
    serve(rt, path, replies, Arc::default())
}

/// `fake`, which also appends each request it reads to `requests`.
fn serve(
    rt: &tokio::runtime::Runtime,
    path: &Path,
    replies: Option<Value>,
    requests: Arc<Mutex<Vec<Value>>>,
) -> Arc<AtomicUsize> {
    let listener = rt.block_on(async { UnixListener::bind(path) }).unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    rt.spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let Some(replies) = &replies else {
                continue;
            };
            let (reader, mut writer) = tokio::io::split(stream);
            let mut line = String::new();
            let _ = BufReader::new(reader).read_line(&mut line).await;
            let request: Value = serde_json::from_str(&line).unwrap_or_default();
            requests.lock().unwrap().push(request.clone());
            let command = request["command"].as_str().unwrap_or_default();
            let reply = match replies.get(command) {
                Some(Value::Null) => continue,
                Some(data) => json!({"status": "ok", "data": data}),
                None => {
                    json!({"status": "error", "message": format!("unknown command: {command}")})
                }
            };
            let _ = writer.write_all(format!("{reply}\n").as_bytes()).await;
        }
    });
    count
}

/// The Node tab's fetch, as `main` runs it on each refresh.
fn fetch(rt: &tokio::runtime::Runtime, control: &Path, adapter: Option<&mut Adapter>) -> App {
    let mut app = App::new(Duration::from_secs(2));
    let client = ControlClient::new(control);
    let gateway = ControlClient::new(&control.with_file_name("gateway.sock"));
    fetch_data(rt, &client, adapter, &gateway, &mut app);
    app
}

#[test]
fn fetch_data_with_a_socket_path_composes_the_adapter_beside_it() {
    let rt = runtime();
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("node.sock");
    fake(
        &rt,
        &control,
        Some(json!({"show_status": {"npub": "npub1node"}})),
    );
    fake(
        &rt,
        &dir.path().join("node-ipv6tun.sock"),
        Some(json!({
            "show_status": {
                "tun_state": "active",
                "tun_name": "fips-a",
                "effective_ipv6_mtu": 1323,
            },
            "show_listening_sockets": {"fips0_addr": "fd00::a", "sockets": []},
        })),
    );

    let mut adapter = adapter(&control);
    let app = fetch(&rt, &control, adapter.as_mut());
    let node = &app.data[&Tab::Node];
    assert_eq!(node["npub"], "npub1node");
    assert_eq!(node["tun_state"], "active");
    assert_eq!(node["tun_name"], "fips-a");
    assert_eq!(node["effective_ipv6_mtu"], 1323);
    assert_eq!(
        app.listening_sockets,
        Some(json!({"fips0_addr": "fd00::a", "sockets": []}))
    );
}

#[test]
fn the_panel_falls_back_to_the_node_socket_when_no_adapter_answers() {
    let rt = runtime();
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("control.sock");
    fake(
        &rt,
        &control,
        Some(json!({
            "show_status": {"tun_state": "disabled", "tun_name": "-", "effective_ipv6_mtu": 1203},
            "show_listening_sockets": {"fips0_addr": "fd00::b", "sockets": []},
        })),
    );

    let mut adapter = adapter(&control);
    let app = fetch(&rt, &control, adapter.as_mut());
    assert_eq!(app.data[&Tab::Node]["effective_ipv6_mtu"], 1203);
    assert_eq!(
        app.listening_sockets,
        Some(json!({"fips0_addr": "fd00::b", "sockets": []}))
    );
}

#[test]
fn an_absent_adapter_is_not_asked_again_for_ten_fetches() {
    let rt = runtime();
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("control.sock");
    // The node answers every TUN key, so only the panel asks the adapter.
    fake(
        &rt,
        &control,
        Some(json!({
            "show_status": {"tun_state": "disabled", "tun_name": "-", "effective_ipv6_mtu": 1203},
            "show_listening_sockets": {"fips0_addr": "fd00::c", "sockets": []},
        })),
    );

    let mut adapter = adapter(&control);
    let app = fetch(&rt, &control, adapter.as_mut());
    assert_eq!(app.listening_sockets.unwrap()["fips0_addr"], "fd00::c");

    // The adapter's socket appears after the first fetch found none.
    let asked = fake(
        &rt,
        &dir.path().join("control-ipv6tun.sock"),
        Some(json!({"show_listening_sockets": {"fips0_addr": "fd00::d", "sockets": []}})),
    );
    for fetches in 2..=12 {
        let app = fetch(&rt, &control, adapter.as_mut());
        let (expected, panel) = if fetches < 12 {
            (0, "fd00::c")
        } else {
            (1, "fd00::d")
        };
        assert_eq!(asked.load(Ordering::SeqCst), expected, "fetch {fetches}");
        assert_eq!(
            app.listening_sockets.unwrap()["fips0_addr"],
            panel,
            "fetch {fetches}"
        );
    }
}

#[test]
fn a_failed_panel_answer_keeps_the_adapter_status_shown() {
    let rt = runtime();
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("control.sock");
    // The node leaves the TUN keys and the panel to the adapter, which
    // answers its status and closes the panel's request unanswered.
    fake(
        &rt,
        &control,
        Some(json!({"show_status": {"npub": "npub1node"}})),
    );
    let asked = fake(
        &rt,
        &dir.path().join("control-ipv6tun.sock"),
        Some(json!({
            "show_status": {
                "tun_state": "active",
                "tun_name": "fips0",
                "effective_ipv6_mtu": 1323,
            },
            "show_listening_sockets": null,
        })),
    );

    let mut adapter = adapter(&control);
    for fetches in 1..=3 {
        let app = fetch(&rt, &control, adapter.as_mut());
        let node = &app.data[&Tab::Node];
        assert_eq!(node["tun_state"], "active", "fetch {fetches}");
        assert_eq!(node["effective_ipv6_mtu"], 1323, "fetch {fetches}");
        assert_eq!(app.listening_sockets, None, "fetch {fetches}");
        assert_eq!(asked.load(Ordering::SeqCst), 2 * fetches, "fetch {fetches}");
    }
}

/// A daemon's replies at one moment: fake control and gateway sockets in
/// their own directory, answering from `node` and `gateway`.
struct Snapshot {
    dir: tempfile::TempDir,
    /// The requests the control socket has read, in order.
    requests: Arc<Mutex<Vec<Value>>>,
}

impl Snapshot {
    /// Start fakes answering `node` on the control socket and `gateway` on
    /// the gateway socket.
    fn new(rt: &tokio::runtime::Runtime, node: Value, gateway: Value) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let requests = Arc::default();
        serve(
            rt,
            &dir.path().join("node.sock"),
            Some(node),
            Arc::clone(&requests),
        );
        fake(rt, &dir.path().join("gateway.sock"), Some(gateway));
        Snapshot { dir, requests }
    }

    /// The `params` of the last `command` request the control socket read.
    fn last_params(&self, command: &str) -> Option<Value> {
        let requests = self.requests.lock().unwrap();
        requests
            .iter()
            .rev()
            .find(|r| r["command"] == command)
            .map(|r| r["params"].clone())
    }

    /// One refresh of `app` from this snapshot, as `main` runs it on each
    /// tick.
    fn refresh(&self, rt: &tokio::runtime::Runtime, app: &mut App) {
        let client = ControlClient::new(&self.dir.path().join("node.sock"));
        let gateway = ControlClient::new(&self.dir.path().join("gateway.sock"));
        fetch_data(rt, &client, None, &gateway, app);
    }
}

/// The whole screen `ui::draw` paints for `app`, one string per row.
fn screen(app: &mut App) -> Vec<String> {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    let mut terminal = Terminal::new(TestBackend::new(200, 50)).unwrap();
    terminal.draw(|frame| ui::draw(frame, app)).unwrap();
    let buf = terminal.backend().buffer();
    (0..buf.area.height)
        .map(|y| {
            (0..buf.area.width)
                .map(|x| buf.cell((x, y)).map(|c| c.symbol()).unwrap_or(" "))
                .collect::<String>()
        })
        .collect()
}

/// Whether any row of `rows` contains `needle`.
fn shows(rows: &[String], needle: &str) -> bool {
    rows.iter().any(|r| r.contains(needle))
}

/// A `show_peers` row with no tree role, so the Peers tab orders it by LQI.
fn peer(name: &str, npub: &str, lqi: f64) -> Value {
    json!({"display_name": name, "npub": npub, "mmp": {"lqi": lqi}})
}

#[test]
fn the_peer_detail_follows_its_peer_when_a_refresh_reorders_the_list() {
    let rt = runtime();
    let status = json!({"npub": "npub1node"});
    let before = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_peers": {"peers": [peer("alice", "npub1alice", 1.0), peer("bob", "npub1bob", 2.0)]},
        }),
        json!({}),
    );
    let after = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_peers": {"peers": [peer("alice", "npub1alice", 3.0), peer("bob", "npub1bob", 2.0)]},
        }),
        json!({}),
    );

    let mut app = App::new(Duration::from_secs(2));
    app.active_tab = Tab::Peers;
    before.refresh(&rt, &mut app);
    app.select_next();
    app.open_detail();
    assert!(shows(&screen(&mut app), "Npub: npub1alice"));

    after.refresh(&rt, &mut app);
    let rows = screen(&mut app);
    assert!(shows(&rows, "Npub: npub1alice"), "{}", rows.join("\n"));
    assert!(!shows(&rows, "Npub: npub1bob"));
}

/// An app on `tab`, refreshed once from `snapshot` and drawn, as the main
/// loop leaves it before the first key.
fn opened(rt: &tokio::runtime::Runtime, tab: Tab, snapshot: &Snapshot) -> App {
    let mut app = App::new(Duration::from_secs(2));
    app.active_tab = tab;
    snapshot.refresh(rt, &mut app);
    screen(&mut app);
    app
}

#[test]
fn the_peer_detail_closes_when_its_peer_leaves_the_list() {
    let rt = runtime();
    let status = json!({"npub": "npub1node"});
    let before = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_peers": {"peers": [peer("alice", "npub1alice", 1.0), peer("bob", "npub1bob", 2.0)]},
        }),
        json!({}),
    );
    let after = Snapshot::new(
        &rt,
        json!({"show_status": status, "show_peers": {"peers": [peer("bob", "npub1bob", 2.0)]}}),
        json!({}),
    );

    let mut app = opened(&rt, Tab::Peers, &before);
    app.select_next();
    app.open_detail();
    assert!(shows(&screen(&mut app), "Npub: npub1alice"));

    after.refresh(&rt, &mut app);
    let rows = screen(&mut app);
    assert!(app.detail_view.is_none(), "{}", rows.join("\n"));
    assert!(!shows(&rows, "Npub: npub1bob"));
}

#[test]
fn disconnect_names_the_selected_peer_after_a_refresh_reorders_the_list() {
    let rt = runtime();
    let status = json!({"npub": "npub1node"});
    let before = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_peers": {"peers": [peer("alice", "npub1alice", 1.0), peer("bob", "npub1bob", 2.0)]},
        }),
        json!({}),
    );
    let after = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_peers": {"peers": [peer("alice", "npub1alice", 3.0), peer("bob", "npub1bob", 2.0)]},
        }),
        json!({}),
    );

    let mut app = opened(&rt, Tab::Peers, &before);
    app.select_next();
    screen(&mut app);

    after.refresh(&rt, &mut app);
    screen(&mut app);
    app.request_disconnect_confirm();
    let confirm = app.confirm_disconnect.as_ref().expect("a confirmation");
    assert_eq!(confirm.npub, "npub1alice");
    assert_eq!(confirm.display_name, "alice");
}

/// A `show_sessions` row for the session with `remote` at its far end.
fn session(name: &str, remote: &str) -> Value {
    json!({"display_name": name, "remote_addr": remote, "state": "established"})
}

#[test]
fn the_session_detail_follows_its_session_when_one_is_inserted_above_it() {
    let rt = runtime();
    let status = json!({"npub": "npub1node"});
    let alice = session("alice", "aaaa000000000000000000000000000a");
    let bob = session("bob", "bbbb000000000000000000000000000b");
    let carol = session("carol", "cccc000000000000000000000000000c");
    let before = Snapshot::new(
        &rt,
        json!({"show_status": status, "show_sessions": {"sessions": [alice, bob]}}),
        json!({}),
    );
    let after = Snapshot::new(
        &rt,
        json!({"show_status": status, "show_sessions": {"sessions": [carol, alice, bob]}}),
        json!({}),
    );

    let mut app = opened(&rt, Tab::Sessions, &before);
    app.select_next();
    app.open_detail();
    assert!(shows(
        &screen(&mut app),
        "Remote Addr: aaaa000000000000000000000000000a"
    ));

    after.refresh(&rt, &mut app);
    let rows = screen(&mut app);
    assert!(
        shows(&rows, "Remote Addr: aaaa000000000000000000000000000a"),
        "{}",
        rows.join("\n")
    );
}

/// A `show_transports` row for a UDP transport bound to `addr`.
fn transport(id: u64, addr: &str) -> Value {
    json!({"transport_id": id, "type": "udp", "state": "up", "local_addr": addr})
}

/// A `show_links` row for link `id` on transport `transport_id`.
fn link(id: u64, transport_id: u64, remote: &str) -> Value {
    json!({
        "link_id": id, "transport_id": transport_id, "direction": "Outbound",
        "state": "connected", "remote_addr": remote,
    })
}

#[test]
fn the_transport_detail_follows_its_transport_when_one_is_inserted_above_it() {
    let rt = runtime();
    let status = json!({"npub": "npub1node"});
    let before = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_transports": {"transports": [transport(11, "0.0.0.0:2121"), transport(12, "0.0.0.0:2122")]},
            "show_links": {"links": []},
        }),
        json!({}),
    );
    let after = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_transports": {"transports": [
                transport(13, "0.0.0.0:2123"), transport(11, "0.0.0.0:2121"), transport(12, "0.0.0.0:2122"),
            ]},
            "show_links": {"links": []},
        }),
        json!({}),
    );

    let mut app = opened(&rt, Tab::Transports, &before);
    app.select_next();
    app.open_detail();
    assert!(shows(&screen(&mut app), "Transport ID: 11"));

    after.refresh(&rt, &mut app);
    let rows = screen(&mut app);
    assert!(shows(&rows, "Transport ID: 11"), "{}", rows.join("\n"));
}

#[test]
fn the_link_detail_follows_its_link_when_one_is_inserted_above_it() {
    let rt = runtime();
    let status = json!({"npub": "npub1node"});
    let before = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_transports": {"transports": [transport(11, "0.0.0.0:2121")]},
            "show_links": {"links": [link(31, 11, "192.0.2.31:2121")]},
        }),
        json!({}),
    );
    let after = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_transports": {"transports": [transport(11, "0.0.0.0:2121")]},
            "show_links": {"links": [link(32, 11, "192.0.2.32:2121"), link(31, 11, "192.0.2.31:2121")]},
        }),
        json!({}),
    );

    let mut app = opened(&rt, Tab::Transports, &before);
    app.expanded_transports.insert(11);
    screen(&mut app);
    app.select_next();
    app.select_next();
    app.open_detail();
    assert!(shows(&screen(&mut app), "Link ID: 31"));

    after.refresh(&rt, &mut app);
    let rows = screen(&mut app);
    assert!(shows(&rows, "Link ID: 31"), "{}", rows.join("\n"));
}

/// A `show_mappings` row mapping `vip` to the mesh node `node`.
fn mapping(vip: &str, node: &str) -> Value {
    json!({
        "virtual_ip": vip, "dns_name": format!("{node}.fips"), "mesh_addr": format!("fd00::{node}"),
        "state": "Active", "sessions": 1, "age_secs": 10, "last_ref_secs": 1,
    })
}

#[test]
fn the_gateway_selection_follows_its_mapping_when_one_is_inserted_above_it() {
    let rt = runtime();
    let node = json!({"show_status": {"npub": "npub1node"}});
    let before = Snapshot::new(
        &rt,
        node.clone(),
        json!({
            "show_gateway": {"pool_total": 10, "pool_allocated": 2},
            "show_mappings": {"mappings": [mapping("100.64.0.1", "a1"), mapping("100.64.0.2", "b2")]},
        }),
    );
    let after = Snapshot::new(
        &rt,
        node,
        json!({
            "show_gateway": {"pool_total": 10, "pool_allocated": 3},
            "show_mappings": {"mappings": [
                mapping("100.64.0.3", "c3"), mapping("100.64.0.1", "a1"), mapping("100.64.0.2", "b2"),
            ]},
        }),
    );

    let mut app = opened(&rt, Tab::Gateway, &before);
    app.select_next();
    let selected = |rows: &[String]| rows.iter().any(|r| r.contains("▶ 100.64.0.1"));
    assert!(selected(&screen(&mut app)));

    after.refresh(&rt, &mut app);
    let rows = screen(&mut app);
    assert!(selected(&rows), "{}", rows.join("\n"));
}

#[test]
fn the_gateway_detail_closes_when_its_virtual_ip_is_handed_to_another_node() {
    let rt = runtime();
    let node = json!({"show_status": {"npub": "npub1node"}});
    let before = Snapshot::new(
        &rt,
        node.clone(),
        json!({
            "show_gateway": {"pool_total": 10, "pool_allocated": 1},
            "show_mappings": {"mappings": [mapping("100.64.0.1", "a1")]},
        }),
    );
    let after = Snapshot::new(
        &rt,
        node,
        json!({
            "show_gateway": {"pool_total": 10, "pool_allocated": 1},
            "show_mappings": {"mappings": [mapping("100.64.0.1", "b2")]},
        }),
    );

    let mut app = opened(&rt, Tab::Gateway, &before);
    app.select_next();
    app.open_detail();
    assert!(shows(&screen(&mut app), "Mesh Addr: fd00::a1"));

    after.refresh(&rt, &mut app);
    let rows = screen(&mut app);
    assert!(app.detail_view.is_none(), "{}", rows.join("\n"));
    assert!(!shows(&rows, "Mesh Addr: fd00::b2"), "{}", rows.join("\n"));
}

#[test]
fn the_gateway_detail_shows_its_mapping_and_closes_when_the_mapping_goes_away() {
    let rt = runtime();
    let node = json!({"show_status": {"npub": "npub1node"}});
    let before = Snapshot::new(
        &rt,
        node.clone(),
        json!({
            "show_gateway": {"pool_total": 10, "pool_allocated": 2},
            "show_mappings": {"mappings": [mapping("100.64.0.1", "a1"), mapping("100.64.0.2", "b2")]},
        }),
    );
    let after = Snapshot::new(
        &rt,
        node,
        json!({
            "show_gateway": {"pool_total": 10, "pool_allocated": 1},
            "show_mappings": {"mappings": [mapping("100.64.0.2", "b2")]},
        }),
    );

    let mut app = opened(&rt, Tab::Gateway, &before);
    app.select_next();
    app.open_detail();
    let rows = screen(&mut app);
    assert!(shows(&rows, "Mapping Detail"), "{}", rows.join("\n"));
    assert!(shows(&rows, "Mesh Addr: fd00::a1"), "{}", rows.join("\n"));
    assert!(!shows(&rows, "Node Addr"), "{}", rows.join("\n"));

    after.refresh(&rt, &mut app);
    let rows = screen(&mut app);
    assert!(app.detail_view.is_none(), "{}", rows.join("\n"));
    assert!(!shows(&rows, "Mapping Detail"), "{}", rows.join("\n"));
}

/// A `show_stats_history_all_peers` row for the peer at `node_addr`.
fn peer_series(name: &str, node_addr: &str) -> Value {
    json!({"node_addr": node_addr, "display_name": name, "is_active": true, "values": [1.0, 2.0, 3.0]})
}

#[test]
fn the_graphs_peer_detail_follows_its_peer_when_one_is_inserted_above_it() {
    let rt = runtime();
    let status = json!({"npub": "npub1node"});
    let history = |peers: Value| json!({"metric": "srtt_ms", "unit": "ms", "peers": peers});
    let before = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_stats_history_all_peers": history(json!([
                peer_series("alice", "a1"), peer_series("bob", "b2"),
            ])),
        }),
        json!({}),
    );
    let after = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_stats_history_all_peers": history(json!([
                peer_series("aaron", "a0"), peer_series("alice", "a1"), peer_series("bob", "b2"),
            ])),
        }),
        json!({}),
    );

    let mut app = App::new(Duration::from_secs(2));
    app.active_tab = Tab::Graphs;
    app.graphs_next_mode();
    before.refresh(&rt, &mut app);
    screen(&mut app);
    app.graphs_peer_select_next();
    app.graphs_open_peer_detail();
    assert!(shows(&screen(&mut app), "bob  srtt_ms"));

    after.refresh(&rt, &mut app);
    let rows = screen(&mut app);
    assert!(shows(&rows, "bob  srtt_ms"), "{}", rows.join("\n"));
}

#[test]
fn the_graphs_peer_view_follows_its_peer_when_one_is_inserted_above_it() {
    let rt = runtime();
    let status = json!({"npub": "npub1node"});
    let stats_peer = |name: &str| json!({"npub": format!("npub1{name}"), "display_name": name});
    let before = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_stats_peers": {"peers": [stats_peer("alice"), stats_peer("bob")]},
            "show_stats_all_history": {},
        }),
        json!({}),
    );
    let after = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_stats_peers": {"peers": [stats_peer("aaron"), stats_peer("alice"), stats_peer("bob")]},
            "show_stats_all_history": {},
        }),
        json!({}),
    );

    let mut app = App::new(Duration::from_secs(2));
    app.active_tab = Tab::Graphs;
    app.graphs_next_mode();
    app.graphs_next_mode();
    before.refresh(&rt, &mut app);
    app.graphs_next_selector();
    assert!(shows(&screen(&mut app), "Graphs — peer bob"));

    after.refresh(&rt, &mut app);
    let rows = screen(&mut app);
    assert!(shows(&rows, "Graphs — peer bob"), "{}", rows.join("\n"));
    let asked = after
        .last_params("show_stats_all_history")
        .expect("a history query");
    assert_eq!(asked["peer"], "npub1bob");
}

#[test]
fn the_graphs_peer_view_follows_its_peer_when_it_disconnects_and_its_npub_becomes_its_address() {
    let rt = runtime();
    let status = json!({"npub": "npub1node"});
    let active = |name: &str, addr: &str| json!({"npub": format!("npub1{name}"), "node_addr": addr, "display_name": name, "is_active": true});
    let bob_addr = "00000000000000000000000000000b0b";
    let before = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_stats_peers": {"peers": [
                active("alice", "00000000000000000000000000000a11"),
                active("bob", bob_addr),
                active("carol", "00000000000000000000000000000ca2"),
            ]},
            "show_stats_all_history": {},
        }),
        json!({}),
    );
    // The daemon lists an inactive peer after the active ones and gives the
    // hex of its node address in place of its npub.
    let after = Snapshot::new(
        &rt,
        json!({
            "show_status": status,
            "show_stats_peers": {"peers": [
                active("alice", "00000000000000000000000000000a11"),
                active("carol", "00000000000000000000000000000ca2"),
                {"npub": bob_addr, "node_addr": bob_addr, "display_name": "bob", "is_active": false},
            ]},
            "show_stats_all_history": {},
        }),
        json!({}),
    );

    let mut app = App::new(Duration::from_secs(2));
    app.active_tab = Tab::Graphs;
    app.graphs_next_mode();
    app.graphs_next_mode();
    before.refresh(&rt, &mut app);
    app.graphs_next_selector();
    assert!(shows(&screen(&mut app), "Graphs — peer bob"));

    after.refresh(&rt, &mut app);
    let rows = screen(&mut app);
    assert!(shows(&rows, "Graphs — peer bob"), "{}", rows.join("\n"));
    let asked = after
        .last_params("show_stats_all_history")
        .expect("a history query");
    assert_eq!(asked["peer"], bob_addr);
}

#[test]
fn the_transport_selection_follows_its_transport_when_a_transport_above_it_expands() {
    let rt = runtime();
    let snapshot = Snapshot::new(
        &rt,
        json!({
            "show_status": {"npub": "npub1node"},
            "show_transports": {"transports": [transport(11, "0.0.0.0:2121"), transport(12, "0.0.0.0:2122")]},
            "show_links": {"links": [link(31, 11, "192.0.2.31:2121")]},
        }),
        json!({}),
    );

    let mut app = opened(&rt, Tab::Transports, &snapshot);
    app.select_next();
    app.select_next();
    app.open_detail();
    assert!(shows(&screen(&mut app), "Transport ID: 12"));

    // What `e` does: expand every transport, then follow the selection.
    app.expanded_transports.insert(11);
    app.follow_selection();
    let rows = screen(&mut app);
    assert!(shows(&rows, "Transport ID: 12"), "{}", rows.join("\n"));
}

#[test]
fn collapsing_all_transports_moves_a_link_selection_to_its_transport_and_closes_the_link_detail() {
    let rt = runtime();
    let snapshot = Snapshot::new(
        &rt,
        json!({
            "show_status": {"npub": "npub1node"},
            "show_transports": {"transports": [transport(11, "0.0.0.0:2121"), transport(12, "0.0.0.0:2122")]},
            "show_links": {"links": [link(31, 11, "192.0.2.31:2121"), link(32, 12, "192.0.2.32:2122")]},
        }),
        json!({}),
    );

    let mut app = opened(&rt, Tab::Transports, &snapshot);
    app.expanded_transports.extend([11, 12]);
    app.follow_selection();
    screen(&mut app);
    // Rows: transport 11, link 31, transport 12, link 32.
    for _ in 0..4 {
        app.select_next();
    }
    app.open_detail();
    assert!(shows(&screen(&mut app), "192.0.2.32:2122"));

    app.collapse_transports();
    assert!(app.detail_view.is_none(), "the link detail stays open");
    assert_eq!(
        app.table_states
            .get(&Tab::Transports)
            .and_then(|s| s.selected()),
        Some(1),
        "the selection is not on transport 12"
    );
    app.open_detail();
    let rows = screen(&mut app);
    assert!(shows(&rows, "Transport ID: 12"), "{}", rows.join("\n"));
}
