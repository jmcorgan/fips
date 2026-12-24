//! A Nostr relay on loopback that says what a test tells it to, for what
//! nostr-sdk's in-process relay does not do: end a subscription it took, or
//! send events nobody asked for. The WebSocket side is only what the relay
//! client needs: the handshake, and text frames.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};

/// What a relay answers one client message with: frames, each a Nostr relay
/// message.
type Script = dyn Fn(&Value) -> Vec<String> + Send + Sync;

/// A running scripted relay. It serves until the test's runtime ends.
pub(in crate::nostr) struct ScriptedRelay {
    pub(in crate::nostr) url: String,
    /// Every client message, with the number of the connection it came on.
    seen: Arc<Mutex<Vec<(usize, Value)>>>,
    push: broadcast::Sender<String>,
}

impl ScriptedRelay {
    /// A relay answering each client message with what `script` gives.
    pub(in crate::nostr) async fn start(
        script: impl Fn(&Value) -> Vec<String> + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (push, _) = broadcast::channel(64);
        let script: Arc<Script> = Arc::new(script);
        let relay = Self {
            url,
            seen: Arc::clone(&seen),
            push: push.clone(),
        };
        tokio::spawn(async move {
            let mut connection = 0;
            while let Ok((stream, _)) = listener.accept().await {
                connection += 1;
                let (seen, script) = (Arc::clone(&seen), Arc::clone(&script));
                let pushed = push.subscribe();
                tokio::spawn(async move {
                    // A connection the client drops ends in an I/O error.
                    let _ = serve(stream, connection, &seen, &*script, pushed).await;
                });
            }
        });
        relay
    }

    /// A relay that takes every event, and answers a subscription with EOSE.
    pub(in crate::nostr) async fn plain() -> Self {
        Self::start(accept).await
    }

    /// Send `frame` on every open connection.
    pub(in crate::nostr) fn push(&self, frame: String) {
        self.push.send(frame).expect("a client is connected");
    }

    /// The subscription requests so far: each one's connection and id.
    pub(in crate::nostr) fn requests(&self) -> Vec<(usize, String)> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, message)| message[0] == "REQ")
            .map(|(connection, message)| (*connection, message[1].as_str().unwrap().to_string()))
            .collect()
    }

    /// How many events of `kind` clients have published.
    pub(in crate::nostr) fn published(&self, kind: u16) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, message)| message[0] == "EVENT" && message[1]["kind"] == kind)
            .count()
    }

    /// Whether `count` subscription requests arrive within `wait`.
    pub(in crate::nostr) async fn requested(&self, count: usize, wait: Duration) -> bool {
        crate::testutil::wait_until(|| self.requests().len() >= count, wait).await
    }
}

/// The answer of a relay that takes every event and holds none.
pub(in crate::nostr) fn accept(message: &Value) -> Vec<String> {
    match message[0].as_str() {
        Some("EVENT") => vec![serde_json::json!(["OK", message[1]["id"], true, ""]).to_string()],
        Some("REQ") => vec![eose(message[1].as_str().unwrap())],
        _ => Vec::new(),
    }
}

/// The relay's EOSE for the subscription `id`.
pub(in crate::nostr) fn eose(id: &str) -> String {
    serde_json::json!(["EOSE", id]).to_string()
}

/// The relay's CLOSED for the subscription `id`, giving `reason`.
pub(in crate::nostr) fn closed(id: &str, reason: &str) -> String {
    serde_json::json!(["CLOSED", id, reason]).to_string()
}

/// `event`, delivered under the subscription `id`.
pub(in crate::nostr) fn delivered(id: &str, event: &nostr::event::Event) -> String {
    serde_json::json!(["EVENT", id, event]).to_string()
}

/// Serve one connection until either side ends it.
async fn serve(
    stream: TcpStream,
    connection: usize,
    seen: &Mutex<Vec<(usize, Value)>>,
    script: &Script,
    mut pushed: broadcast::Receiver<String>,
) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    let mut key = String::new();
    loop {
        let mut line = String::new();
        read.read_line(&mut line).await?;
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("sec-websocket-key")
        {
            key = value.trim().to_string();
        }
    }
    let answer = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\r\n",
        accept_key(&key)
    );
    write.write_all(answer.as_bytes()).await?;

    let (messages, mut incoming) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok(Some(message)) = read_text(&mut read).await {
            if messages.send(message).is_err() {
                break;
            }
        }
    });
    loop {
        tokio::select! {
            message = incoming.recv() => {
                let Some(message) = message else { return Ok(()) };
                let message: Value = serde_json::from_str(&message).unwrap();
                let frames = script(&message);
                seen.lock().unwrap().push((connection, message));
                for frame in frames {
                    write_text(&mut write, &frame).await?;
                }
            }
            Ok(frame) = pushed.recv() => write_text(&mut write, &frame).await?,
        }
    }
}

/// The next text frame's payload, or `None` at a close frame. The relay
/// client sends no message in fragments.
async fn read_text(read: &mut (impl AsyncReadExt + Unpin)) -> std::io::Result<Option<String>> {
    loop {
        let mut head = [0u8; 2];
        read.read_exact(&mut head).await?;
        let len = match head[1] & 0x7f {
            126 => u64::from(read.read_u16().await?),
            127 => read.read_u64().await?,
            len => u64::from(len),
        };
        let mut mask = [0u8; 4];
        read.read_exact(&mut mask).await?;
        let mut payload = vec![0u8; len as usize];
        read.read_exact(&mut payload).await?;
        for (at, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[at % 4];
        }
        match head[0] & 0x0f {
            0x1 => return Ok(Some(String::from_utf8(payload).unwrap())),
            0x8 => return Ok(None),
            _ => {}
        }
    }
}

/// Send `text` as one unmasked text frame.
async fn write_text(write: &mut (impl AsyncWriteExt + Unpin), text: &str) -> std::io::Result<()> {
    let mut frame = vec![0x81];
    match text.len() {
        len @ ..126 => frame.push(len as u8),
        len @ 126..=0xffff => {
            frame.push(126);
            frame.extend((len as u16).to_be_bytes());
        }
        len => {
            frame.push(127);
            frame.extend((len as u64).to_be_bytes());
        }
    }
    frame.extend(text.as_bytes());
    write.write_all(&frame).await
}

/// The handshake's proof that the server read `key` (RFC 6455 Section 4.2.2):
/// the base64 of a SHA-1 digest.
fn accept_key(key: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let digest = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    );
    let mut text = String::new();
    for chunk in digest.as_ref().chunks(3) {
        let mut bits = [0u8; 3];
        bits[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, bits[0], bits[1], bits[2]]);
        for at in 0..4 {
            if at <= chunk.len() {
                let index = (bits >> (18 - 6 * at)) & 0x3f;
                text.push(ALPHABET[index as usize] as char);
            } else {
                text.push('=');
            }
        }
    }
    text
}
