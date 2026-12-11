//! IRC client with ATPROTO-CHALLENGE SASL support.
//!
//! This is the main entry point for SDK consumers. It manages the TCP
//! connection, IRC registration, CAP/SASL negotiation, and emits events.
//! Supports both plaintext and TLS connections.
//!
//! ## SASL Authentication
//!
//! Two SASL methods are supported:
//!
//! - **`web-token`**: A short-lived token minted by the auth broker after OAuth.
//!   Set `config.sasl_token` and `config.sasl_method = "web-token"`. The token is
//!   sent as the SASL payload and verified against the server's in-memory token map.
//!   Tokens expire after 5 minutes. Best for web and mobile clients that go through
//!   the OAuth broker flow.
//!
//! - **`crypto`**: Direct cryptographic challenge-response using the user's AT Protocol
//!   signing key. Set `config.sasl_method = "crypto"` and provide a DID + signing key.
//!   The server sends a challenge; the client signs it; the server verifies against the
//!   DID document. Best for bots and CLI tools with direct key access.
//!
//! ## Reconnection
//!
//! The SDK does not implement automatic reconnection. Consumers should implement
//! their own reconnect logic with exponential backoff (e.g., 2→4→8→16→30s cap)
//! to avoid overwhelming the server. Listen for [`Event::Disconnected`] and retry.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::Result;
use base64::Engine;
use std::collections::HashMap;
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls;

use crate::auth::{self, ChallengeSigner};
use crate::event::Event;
use crate::irc::Message;
use crate::refusal::{self, Refusal};

/// Registry for pending echo-message callbacks.
/// When a client sends a PRIVMSG with a `+freeq.at/echo-nonce` tag, the nonce
/// is registered here. When the echo comes back, the msgid is sent via the oneshot.
type EchoRegistry =
    std::sync::Arc<parking_lot::Mutex<HashMap<String, tokio::sync::oneshot::Sender<String>>>>;

/// Configuration for connecting to an IRC server.
#[derive(Clone)]
pub struct ConnectConfig {
    /// Server address (host:port).
    pub server_addr: String,
    /// Desired nickname.
    pub nick: String,
    /// Username (ident).
    pub user: String,
    /// Real name.
    pub realname: String,
    /// Use TLS.
    pub tls: bool,
    /// Skip TLS certificate verification (for self-signed certs).
    pub tls_insecure: bool,
    /// One-time web-token for SASL WEB-TOKEN authentication (from OAuth flow).
    pub web_token: Option<String>,
    /// WebSocket URL — `wss://host/path` or `ws://host/path`. When set, the
    /// SDK connects via WebSocket instead of raw TCP. Mirrors the JS
    /// client's transport (`freeq-sdk-js/src/transport.ts`) so iOS can
    /// reach the server on networks that block port 6667.
    pub websocket_url: Option<String>,
    /// Keeps this device's signing key across connects. `None`: a fresh
    /// session key every connect.
    pub device_key_store: Option<Arc<dyn crate::device_key::DeviceKeyStore>>,
    /// Publishes a stored key that is not yet published.
    pub enrollment: Option<Arc<dyn crate::device_key::Enrollment>>,
    /// The published record's `label`, e.g. the device's name.
    pub device_label: Option<String>,
    /// This connect follows a new sign-in, not a saved login or a reconnect.
    /// Only then is a stored key the account has retired replaced.
    pub fresh_sign_in: bool,
    /// Checks the signature on every received message, act and TAGMSG, and
    /// puts a verdict on each. Built without an origin base, it asks the
    /// connected server ([`server_http_origin`]). `None`: no verdicts.
    pub key_lookup: Option<Arc<crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>>>,
    /// The account this agent acts for, named in the SASL response so its
    /// agent records can admit the agent.
    pub owner_did: Option<String>,
}

impl std::fmt::Debug for ConnectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectConfig")
            .field("server_addr", &self.server_addr)
            .field("nick", &self.nick)
            .field("user", &self.user)
            .field("realname", &self.realname)
            .field("tls", &self.tls)
            .field("tls_insecure", &self.tls_insecure)
            .field("web_token", &self.web_token)
            .field("websocket_url", &self.websocket_url)
            .field("device_key_store", &self.device_key_store.is_some())
            .field("enrollment", &self.enrollment.is_some())
            .field("device_label", &self.device_label)
            .field("fresh_sign_in", &self.fresh_sign_in)
            .field("key_lookup", &self.key_lookup.is_some())
            .field("owner_did", &self.owner_did)
            .finish()
    }
}

impl Default for ConnectConfig {
    fn default() -> Self {
        Self {
            server_addr: "127.0.0.1:6667".to_string(),
            nick: "user".to_string(),
            user: "user".to_string(),
            realname: "IRC AT SDK User".to_string(),
            tls: false,
            tls_insecure: false,
            web_token: None,
            websocket_url: None,
            device_key_store: None,
            enrollment: None,
            device_label: None,
            fresh_sign_in: false,
            key_lookup: None,
            owner_did: None,
        }
    }
}

/// Where a server answers HTTP, from the address its IRC port is reached at.
/// Anything public is https on the default port; a loopback server is a local
/// build serving its web API in the clear on the port it defaults to.
pub fn server_http_origin(server_addr: &str) -> String {
    let host = server_addr.rsplit_once(':').map_or(server_addr, |(h, _)| h);
    if matches!(host, "localhost" | "127.0.0.1" | "::1") {
        format!("http://{host}:8080")
    } else {
        format!("https://{host}")
    }
}

impl ConnectConfig {
    /// Validate configuration fields. Returns an error describing the first invalid field.
    pub fn validate(&self) -> Result<(), String> {
        if self.server_addr.is_empty() {
            return Err("server_addr must not be empty".into());
        }
        if self.nick.is_empty() || self.nick.len() > 64 {
            return Err("nick must be 1-64 characters".into());
        }
        if self.nick.contains(|c: char| {
            c.is_control()
                || c == ' '
                || c == ','
                || c == '*'
                || c == '?'
                || c == '!'
                || c == '@'
                || c == '#'
        }) {
            return Err("nick contains invalid characters".into());
        }
        if self.user.is_empty() {
            return Err("user must not be empty".into());
        }
        if self.tls_insecure && !self.tls {
            tracing::warn!("tls_insecure has no effect when tls is false");
        }
        Ok(())
    }
}

/// Commands the consumer can send to the client.
#[derive(Debug)]
pub enum Command {
    Join(String),
    /// A PRIVMSG, with any client tags the caller wants on it. The tags are
    /// part of what gets signed (the ones the chat document covers), so they
    /// travel with the command rather than being pre-formatted into a `Raw`
    /// line — a signature cannot cover bytes the signer never sees.
    Privmsg {
        target: String,
        text: String,
        tags: std::collections::HashMap<String, String>,
    },
    /// Send a `draft/multiline` BATCH. Used when the assembled body
    /// either contains `\n` (one chunk per logical line, concat=false)
    /// or exceeds a single line and needs ciphertext-style chunking
    /// (concat=true on every chunk after the first). Opener tags ride
    /// on the BATCH opener; the SDK reuses the consumer-supplied chunks
    /// verbatim — no internal line-splitting — so the wire shape is
    /// fully controlled by the caller.
    SendMultiline {
        target: String,
        chunks: Vec<MultilineChunk>,
        opener_tags: std::collections::HashMap<String, String>,
    },
    /// A TAGMSG — tags, no body. Structured for the same reason `Privmsg` is:
    /// a delete or a reaction *is* its tags, so the signer has to see them
    /// before they reach the wire. Ephemera (typing, AV signalling) travel as
    /// TAGMSGs too and are deliberately left unsigned.
    Tagmsg {
        target: String,
        tags: std::collections::HashMap<String, String>,
    },
    /// A coordination event: the TAGMSG a task event is stored as, and the
    /// companion message that renders it.
    ///
    /// Structured, and one command for the pair, because the two halves are
    /// two documents that have to agree: the TAGMSG signs the coordination
    /// document over `event_id`, and the message signs itself with the same
    /// coordination tags inside it. `event_id` arrives already minted — the
    /// caller was handed it before this reached the wire, and the signature
    /// covers exactly that id.
    CoordinationEvent {
        channel: String,
        event_id: String,
        event_type: String,
        /// The wire value of `+freeq.at/payload`, already percent-encoded.
        payload: String,
        ref_id: Option<String>,
        /// The kind of evidence an `evidence_attach` carries. Rides as
        /// `+freeq.at/evidence-type` and is covered by both signatures.
        evidence_type: Option<String>,
        human_text: String,
    },
    /// A task event: the signed TAGMSG that *is* the event, and the companion
    /// line that renders it for the people in the room.
    ///
    /// Structured, and one command for the pair, because the two halves are
    /// two documents that have to agree. `event_id` arrives already minted —
    /// the caller was handed it before this reached the wire, and the
    /// signature covers exactly that id. `done` carries back the one answer a
    /// caller must not miss: a task event is never sent unsigned, so a session
    /// that cannot sign is an error rather than a quieter send.
    Act {
        target: String,
        event_id: String,
        tags: std::collections::HashMap<String, String>,
        human_text: String,
        done: tokio::sync::oneshot::Sender<Result<()>>,
    },
    /// A task's history, its failing rulings left out
    /// ([`ClientHandle::task_history`]). Answered off the read loop, by the
    /// connection's task-event line, which holds the checker and the bearer;
    /// nothing is written.
    TaskHistory {
        act_id: String,
        done: tokio::sync::oneshot::Sender<std::result::Result<TaskHistory, ()>>,
    },
    Raw(String),
    Quit(Option<String>),
}

/// One chunk of a `draft/multiline` send. `concat=true` translates to
/// `draft/multiline-concat` on the wire — receivers join with no
/// separator. The first chunk's `concat` is conventionally `false`.
#[derive(Debug, Clone)]
pub struct MultilineChunk {
    pub body: String,
    pub concat: bool,
}

/// Per-PRIVMSG byte budget for a multiline chunk. Kept safely under the wire
/// line cap (matches the JS SDK). A source line longer than this is split into
/// `concat` continuation chunks.
const MULTILINE_PER_CHUNK_BYTES: usize = 6400;
/// Per-BATCH ceilings (freeq server's advertised `draft/multiline` policy). A
/// send exceeding either is split across SEVERAL batches (several logical
/// messages) rather than one oversized batch the server would reject.
const MULTILINE_MAX_LINES: usize = 100;
const MULTILINE_MAX_BYTES: usize = 40000;

/// Split `text` into `draft/multiline` chunks so the assembled body is
/// byte-identical to the input. Source lines (`\n`-separated) open a new chunk
/// with `concat=false`; a line longer than `budget` bytes is hard-split into
/// `concat=true` continuation chunks (rejoined with no separator). An empty
/// source line emits an empty non-concat chunk so blank lines survive.
/// Splits only on UTF-8 char boundaries.
fn chunk_multiline_body(text: &str, budget: usize) -> Vec<MultilineChunk> {
    let mut out = Vec::new();
    for line in text.split('\n') {
        if line.is_empty() {
            out.push(MultilineChunk {
                body: String::new(),
                concat: false,
            });
            continue;
        }
        let mut first = true;
        let mut start = 0;
        while start < line.len() {
            let mut end = (start + budget).min(line.len());
            while end > start && !line.is_char_boundary(end) {
                end -= 1;
            }
            // A single char wider than the budget: take at least that char.
            if end == start {
                end = start + 1;
                while end < line.len() && !line.is_char_boundary(end) {
                    end += 1;
                }
            }
            out.push(MultilineChunk {
                body: line[start..end].to_string(),
                concat: !first,
            });
            first = false;
            start = end;
        }
    }
    out
}

/// Group chunks into batches that each stay within the server's per-batch
/// `max-lines` / `max-bytes` policy. A batch boundary is only taken at a
/// non-`concat` chunk, so a hard-split line is never severed across batches.
fn group_chunks_into_batches(
    chunks: Vec<MultilineChunk>,
    max_lines: usize,
    max_bytes: usize,
) -> Vec<Vec<MultilineChunk>> {
    let mut groups: Vec<Vec<MultilineChunk>> = Vec::new();
    let mut cur: Vec<MultilineChunk> = Vec::new();
    let mut cur_len = 0usize;
    for c in chunks {
        let sep = if !cur.is_empty() && !c.concat { 1 } else { 0 };
        let starts_new = !cur.is_empty()
            && !c.concat
            && (cur.len() + 1 > max_lines || cur_len + sep + c.body.len() > max_bytes);
        if starts_new {
            groups.push(std::mem::take(&mut cur));
            cur_len = 0;
        }
        cur_len += (if !cur.is_empty() && !c.concat { 1 } else { 0 }) + c.body.len();
        cur.push(c);
    }
    if !cur.is_empty() {
        groups.push(cur);
    }
    groups
}

/// State for one in-flight inbound `draft/multiline` batch — the
/// opener-derived metadata plus the accumulated chunks. Cleared when
/// the BATCH closer fires.
#[derive(Debug)]
struct InboundMultilineBatch {
    target: String,
    from: String,
    opener_tags: std::collections::HashMap<String, String>,
    lines: Vec<MultilineChunk>,
    parent_batch_id: Option<String>,
}

/// Negotiated capability state, shared between the read loop (which
/// populates it from CAP LS/ACK) and the `ClientHandle` (which reads it
/// to decide e.g. whether a `\n`-bearing `privmsg` should auto-route
/// to a `draft/multiline` BATCH, and how big a batch may be).
#[derive(Default)]
pub(crate) struct CapsState {
    /// Cap names the server ACKed.
    acked: HashSet<String>,
    /// Server-advertised `draft/multiline` `(max_bytes, max_lines)`, parsed
    /// from the CAP LS value. `None` until an LS line carries params, in which
    /// case sends fall back to the built-in `MULTILINE_MAX_*` defaults.
    multiline_policy: Option<(usize, usize)>,
}
pub(crate) type CapsAcked = Arc<parking_lot::Mutex<CapsState>>;

/// Session-learned nick↔DID bindings, shared between the read loop (which
/// learns them) and `ClientHandle` (which resolves send targets through
/// them). The two directions deliberately have different lifetimes:
///
/// - `nick_to_did` is addressing-grade: cleared when the nick's owner quits,
///   because a released nick can be recycled by someone else and routing
///   must never follow a stale binding.
/// - `did_to_nick` is display/keying-grade and retained: a DID is permanent,
///   and a DM thread must keep its key (and name) after the peer goes
///   offline. A rename overwrites it on the next join/whois/message.
#[derive(Default)]
pub(crate) struct DidMapsState {
    /// lowercase nick → DID. Addressing-grade; cleared on QUIT.
    nick_to_did: HashMap<String, String>,
    /// DID → lowercase nick. Display/keying-grade; survives QUIT.
    did_to_nick: HashMap<String, String>,
    /// This session's own DID, learned at SASL success. Here rather than in
    /// its own cell because a caller asking "who am I addressing as" is
    /// asking the same map every other address question goes through.
    own_did: Option<String>,
    /// lowercase nicks whose binding came from a message whose signature
    /// checked out on the sender's device.
    verified: HashSet<String>,
}

impl DidMapsState {
    /// Learn an authoritative binding (extended-join, WHOIS 330, account
    /// tag). Returns true when new/changed — the caller emits
    /// [`Event::MemberDid`] exactly then.
    ///
    /// `verified`: the message that taught it carried a device verdict. A
    /// verified binding replaces any other; an unverified one replaces
    /// nothing that was learned verified.
    fn learn(&mut self, nick: &str, did: &str, verified: bool) -> bool {
        let lc = nick.to_lowercase();
        let current = self.nick_to_did.get(&lc).map(|d| d.as_str());
        if !verified && current != Some(did) && self.verified.contains(&lc) {
            return false;
        }
        let is_new = current != Some(did);
        if verified {
            self.verified.insert(lc.clone());
        } else if is_new {
            self.verified.remove(&lc);
        }
        // A DID keeps one nick: drop the pairing this one replaces.
        if let Some(previous) = self.did_to_nick.get(did).filter(|n| **n != lc).cloned() {
            self.nick_to_did.remove(&previous);
            self.verified.remove(&previous);
        }
        self.nick_to_did.insert(lc.clone(), did.to_string());
        self.did_to_nick.insert(did.to_string(), lc);
        is_new
    }

    /// Learn the display direction only (CHATHISTORY TARGETS): the display
    /// nick may be historical, so it must not become an addressing binding.
    fn learn_display(&mut self, did: &str, nick: &str) {
        self.did_to_nick
            .insert(did.to_string(), nick.to_lowercase());
    }

    /// The peer's DID whose retained display nick is `nick`, if any.
    fn reverse_did_for_nick(&self, nick: &str) -> Option<String> {
        let lc = nick.to_lowercase();
        self.did_to_nick
            .iter()
            .find(|(_, n)| **n == lc)
            .map(|(d, _)| d.clone())
    }

    /// DM buffer/thread key: loose resolution (addressing map, then the
    /// retained display binding) so an offline peer's thread keeps one key.
    fn dm_key(&self, peer: &str) -> String {
        crate::address::dm_peer_key(peer, |n| {
            self.nick_to_did
                .get(&n.to_lowercase())
                .cloned()
                .or_else(|| self.reverse_did_for_nick(n))
        })
    }

    /// Wire target: strict resolution (addressing map only) — routing never
    /// rides a display binding.
    fn wire_target(&self, peer: &str) -> String {
        crate::address::dm_peer_key(peer, |n| self.nick_to_did.get(&n.to_lowercase()).cloned())
    }

    /// A nick's owner quit: forget the addressing binding (the nick can be
    /// recycled) but keep the display binding (the DID is permanent).
    fn forget_nick(&mut self, nick: &str) {
        self.nick_to_did.remove(&nick.to_lowercase());
        self.verified.remove(&nick.to_lowercase());
    }

    /// Record who this session authenticated as.
    fn set_own_did(&mut self, did: &str) {
        self.own_did = Some(did.to_string());
    }

    /// A user renamed: move their addressing binding to the new nick and
    /// refresh the display binding.
    fn rename(&mut self, old_nick: &str, new_nick: &str) {
        if let Some(did) = self.nick_to_did.remove(&old_nick.to_lowercase()) {
            let verified = self.verified.remove(&old_nick.to_lowercase());
            self.learn(new_nick, &did, verified);
        }
    }
}

pub(crate) type DidMaps = Arc<parking_lot::Mutex<DidMapsState>>;

/// Compute the DM key for an inbound/echoed message, or `None` for channels.
/// The peer is the non-self end: our echo's peer is the target, an incoming
/// message's peer is the sender.
fn dm_key_for(maps: &DidMaps, own_nick: &str, from: &str, target: &str) -> Option<String> {
    if target.starts_with('#') || target.starts_with('&') {
        return None;
    }
    let peer = if from.eq_ignore_ascii_case(own_nick) {
        target
    } else {
        from
    };
    Some(maps.lock().dm_key(peer))
}

/// A task's history as the connected server answers
/// `GET /api/v1/actions/{id}` (`act_id`, `venue`, `task`, and `events`, each
/// with `event_id`, `canonical`, `signature`, `actor_did`, `venue`,
/// `confirm_state` and `timestamp`), every field it sent, with each ruling
/// that fails its referee check and each receipt marked ignored left out of
/// `events` ([`ClientHandle::task_history`]).
pub type TaskHistory = serde_json::Value;

/// A handle to a running IRC client connection.
#[derive(Clone)]
pub struct ClientHandle {
    cmd_tx: mpsc::Sender<Command>,
    echo_registry: EchoRegistry,
    caps_acked: CapsAcked,
    did_maps: DidMaps,
}

impl ClientHandle {
    /// Resolve a DM send target to the peer's DID when addressing-grade
    /// known (strict map only — never a display binding), else unchanged.
    /// Channels pass through. The signature canonical covers the resolved
    /// target, matching what the server verifies.
    fn resolve_wire_target(&self, target: &str) -> String {
        if target.starts_with('#') || target.starts_with('&') {
            return target.to_string();
        }
        self.did_maps.lock().wire_target(target)
    }

    /// The DID this session authenticated as, or `None` for a guest session
    /// and before SASL succeeds.
    ///
    /// A signed task event names its actor, so anything building one needs
    /// the answer; it is the same identity `+freeq.at/from` carries.
    pub fn authenticated_did(&self) -> Option<String> {
        self.did_maps.lock().own_did.clone()
    }

    /// The DID a DM to `target` will actually be addressed to, if the peer is
    /// addressing-grade known. `None` for a channel, and for a nick we hold no
    /// authoritative binding for.
    ///
    /// That `None` is the difference between a signed DM and an unsigned one:
    /// a bare nick has no venue any verifier could rebuild, so the signer
    /// declines it. A client that wants a first DM signed can ask the server
    /// who the peer is (WHOIS) and send once the answer lands.
    pub fn identified_dm_peer(&self, target: &str) -> Option<String> {
        if target.starts_with('#') || target.starts_with('&') {
            return None;
        }
        let resolved = self.resolve_wire_target(target);
        crate::address::is_did(&resolved).then_some(resolved)
    }

    pub async fn join(&self, channel: &str) -> Result<()> {
        self.cmd_tx.send(Command::Join(channel.to_string())).await?;
        Ok(())
    }

    /// Send a PRIVMSG. If `text` contains `\n` and the server acked
    /// `draft/multiline` + `batch`, the SDK auto-routes the send to a
    /// `draft/multiline` BATCH (one chunk per source line) so the
    /// wire stays valid. Single-line text goes out as one PRIVMSG
    /// unchanged.
    ///
    /// `\n`-bearing text against a server that didn't ack the cap
    /// still goes out as a single (malformed) PRIVMSG — callers
    /// targeting old servers should pre-encode or call
    /// `send_multiline_chunks` with explicit chunks.
    pub async fn privmsg(&self, target: &str, text: &str) -> Result<()> {
        let target = &self.resolve_wire_target(target);
        // Route through multiline when the text spans lines OR is long enough
        // that a single PRIVMSG would risk server-side truncation.
        let multiline_ready = (text.contains('\n') || text.len() > MULTILINE_PER_CHUNK_BYTES) && {
            let caps = self.caps_acked.lock();
            caps.acked.contains("draft/multiline") && caps.acked.contains("batch")
        };
        if multiline_ready {
            self.send_chunked_multiline(target, text, std::collections::HashMap::new())
                .await?;
        } else {
            self.cmd_tx
                .send(Command::Privmsg {
                    target: target.to_string(),
                    text: text.to_string(),
                    tags: std::collections::HashMap::new(),
                })
                .await?;
        }
        Ok(())
    }

    /// Send a multi-line message via `draft/multiline` BATCH. Splits
    /// `text` on `\n` boundaries by default — each logical line becomes
    /// one wire chunk with `concat=false` so receivers reassemble with
    /// `\n` separators. Pass `opener_tags` for client-only tags that
    /// should ride on the BATCH opener (e.g. commit-reveal payloads).
    ///
    /// For ciphertext-style chunking (one assembled blob split into
    /// fixed-size pieces with concat=true), construct the `Vec<MultilineChunk>`
    /// directly and use `send_multiline_chunks`.
    pub async fn send_multiline(
        &self,
        target: &str,
        text: &str,
        opener_tags: std::collections::HashMap<String, String>,
    ) -> Result<()> {
        // Length-splits long lines into concat chunks and multi-batches when
        // the send exceeds the server's per-batch policy, so the assembled
        // body is byte-identical regardless of size.
        self.send_chunked_multiline(target, text, opener_tags).await
    }

    /// Lower-level multiline send: caller supplies the wire chunks
    /// directly. Use this when you need control over `concat` flags
    /// (e.g. splitting a single-line ciphertext into byte-sized pieces).
    pub async fn send_multiline_chunks(
        &self,
        target: &str,
        chunks: Vec<MultilineChunk>,
        opener_tags: std::collections::HashMap<String, String>,
    ) -> Result<()> {
        let target = &self.resolve_wire_target(target);
        self.cmd_tx
            .send(Command::SendMultiline {
                target: target.to_string(),
                chunks,
                opener_tags,
            })
            .await?;
        Ok(())
    }

    /// Chunk `text` for `draft/multiline` and emit it as one or more batches:
    /// long lines are hard-split into `concat` continuation chunks, and a send
    /// exceeding the server's per-batch policy is spread across several
    /// batches. The assembled body is byte-identical to `text`. `opener_tags`
    /// are applied to every emitted batch.
    async fn send_chunked_multiline(
        &self,
        target: &str,
        text: &str,
        opener_tags: std::collections::HashMap<String, String>,
    ) -> Result<()> {
        // Respect the peer's advertised per-batch policy if it sent one,
        // else fall back to freeq's defaults. The per-chunk (per-line) budget
        // stays fixed — it's headroom under the wire cap, not a batch limit.
        let (max_bytes, max_lines) = self
            .caps_acked
            .lock()
            .multiline_policy
            .unwrap_or((MULTILINE_MAX_BYTES, MULTILINE_MAX_LINES));
        let chunks = chunk_multiline_body(text, MULTILINE_PER_CHUNK_BYTES);
        let groups = group_chunks_into_batches(chunks, max_lines, max_bytes);
        for group in groups {
            self.cmd_tx
                .send(Command::SendMultiline {
                    target: target.to_string(),
                    chunks: group,
                    opener_tags: opener_tags.clone(),
                })
                .await?;
        }
        Ok(())
    }

    pub async fn quit(&self, message: Option<&str>) -> Result<()> {
        self.cmd_tx
            .send(Command::Quit(message.map(|s| s.to_string())))
            .await?;
        Ok(())
    }

    pub async fn raw(&self, line: &str) -> Result<()> {
        self.cmd_tx.send(Command::Raw(line.to_string())).await?;
        Ok(())
    }

    /// Send a tagged message and await the server-assigned msgid via echo-message.
    ///
    /// This inserts a unique nonce tag (`+freeq.at/echo-nonce`) that the client
    /// loop matches against incoming echo-messages. Requires `echo-message` cap.
    ///
    /// Returns the server-assigned `msgid`.
    pub async fn send_and_await_echo(
        &self,
        target: &str,
        text: &str,
        mut tags: std::collections::HashMap<String, String>,
    ) -> Result<String> {
        let nonce = format!("echo-{:016x}", rand::random::<u64>());
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.echo_registry.lock().insert(nonce.clone(), tx);
        tags.insert("+freeq.at/echo-nonce".to_string(), nonce.clone());
        self.send_tagged(target, text, tags).await?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
            Ok(Ok(msgid)) => Ok(msgid),
            Ok(Err(_)) => anyhow::bail!("Echo channel dropped"),
            Err(_) => {
                self.echo_registry.lock().remove(&nonce);
                anyhow::bail!("Timed out waiting for echo-message msgid")
            }
        }
    }

    /// Send a message with IRCv3 tags (for rich media). If `text`
    /// contains `\n` and the server acked `draft/multiline` + `batch`,
    /// the SDK auto-routes the send to a `draft/multiline` BATCH with
    /// the given tags on the opener — same auto-routing behavior as
    /// `privmsg`. Otherwise emits a single tagged PRIVMSG.
    pub async fn send_tagged(
        &self,
        target: &str,
        text: &str,
        tags: std::collections::HashMap<String, String>,
    ) -> Result<()> {
        let target = &self.resolve_wire_target(target);
        let multiline_ready = (text.contains('\n') || text.len() > MULTILINE_PER_CHUNK_BYTES) && {
            let caps = self.caps_acked.lock();
            caps.acked.contains("draft/multiline") && caps.acked.contains("batch")
        };
        if multiline_ready {
            self.send_chunked_multiline(target, text, tags).await?;
        } else {
            // Structured, not `Raw`: a tagged message is signed like any other
            // (its reply and coordination tags are inside the document), and
            // the signer has to see the tags to cover them.
            self.cmd_tx
                .send(Command::Privmsg {
                    target: target.to_string(),
                    text: text.to_string(),
                    tags,
                })
                .await?;
        }
        Ok(())
    }

    /// Send a media attachment to a target (channel or user).
    pub async fn send_media(
        &self,
        target: &str,
        media: &crate::media::MediaAttachment,
    ) -> Result<()> {
        self.send_tagged(target, &media.fallback_text(), media.to_tags())
            .await
    }

    /// Send a TAGMSG (tags-only, no body) to a target.
    ///
    /// Structured, not `Raw`: a delete or a reaction is signed over the tags
    /// that carry it, and one place has to see them to sign them.
    ///
    /// A DM peer resolves to their DID exactly as it does for a message send —
    /// the signer derives the venue from the target it is handed, so routing
    /// a mutation to a bare nick when the DID is known would send it unsigned
    /// for no reason.
    pub async fn send_tagmsg(
        &self,
        target: &str,
        tags: std::collections::HashMap<String, String>,
    ) -> Result<()> {
        let target = self.resolve_wire_target(target);
        self.cmd_tx.send(Command::Tagmsg { target, tags }).await?;
        Ok(())
    }

    /// Send a task event: the signed TAGMSG that *is* the event, then the
    /// plain-text companion that renders it for people. Returns the event's
    /// id — which, for an opener, is the task's id for the rest of its life.
    ///
    /// `tags` is the whole document, built by [`crate::act::act_tags`] or by
    /// hand. Nothing here reads it: this sends whatever act tags it is given,
    /// under any kind and any verb, and which verbs a kind allows is the rules
    /// file's business, not this method's.
    ///
    /// `human_text` follows [`ClientHandle::quit`]'s shape: `None` for the
    /// line [`crate::act::act_line`] writes for these tags, `Some("")` for no
    /// companion at all, `Some(line)` for the caller's own words.
    ///
    /// The one place this differs from every other send here: **it never falls
    /// back to unsigned**. A message sent without a signature is still a
    /// message, but an unsigned task event is refused at the server's door and
    /// asserts nothing — so no key, no account, or a bare-nick DM with no
    /// venue a verifier could rebuild is an error the caller is handed.
    pub async fn send_act(
        &self,
        target: &str,
        tags: std::collections::HashMap<String, String>,
        human_text: Option<&str>,
    ) -> Result<String> {
        let event_id = crate::chatsig::new_event_id();
        let human_text = match human_text {
            Some(line) => line.to_string(),
            None => {
                let kind = tags
                    .get("+freeq.at/act")
                    .map(String::as_str)
                    .unwrap_or_default();
                let verb = tags
                    .get("+freeq.at/act-verb")
                    .map(String::as_str)
                    .unwrap_or_default();
                let fields: Vec<(&str, &str)> = tags
                    .iter()
                    .filter_map(|(name, value)| {
                        name.strip_prefix("+freeq.at/act-")
                            .map(|field| (field, value.as_str()))
                    })
                    .collect();
                crate::act::act_line(kind, verb, &fields)
            }
        };
        let (done, answer) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(Command::Act {
                target: self.resolve_wire_target(target),
                event_id: event_id.clone(),
                tags,
                human_text,
                done,
            })
            .await?;
        answer.await.map_err(|_| {
            anyhow::anyhow!("the connection ended before the task event was sent")
        })??;
        Ok(event_id)
    }

    /// The history of the task `act_id` as the connected server holds it,
    /// with every ruling in it that fails its referee check left out, as a
    /// failing ruling never goes up as an [`Event::Act`]; a ruling that
    /// counts or cannot be checked stays. A receipt the server filed and
    /// marked ignored is left out too. Read with the session bearer within
    /// 10 s, as the read of the connected server's key set. Fails when the
    /// history cannot be read or does not answer in that time, when this
    /// client checks no signatures (no [`ConnectConfig::key_lookup`]), and
    /// when the connection ends first.
    pub async fn task_history(&self, act_id: &str) -> Result<TaskHistory> {
        let (done, answer) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(Command::TaskHistory {
                act_id: act_id.to_string(),
                done,
            })
            .await?;
        answer
            .await
            .map_err(|_| anyhow::anyhow!("the connection ended before the task history was read"))?
            .map_err(|()| anyhow::anyhow!("the task history could not be read"))
    }

    /// Start a new AV (voice/video) call in `channel`. The server
    /// replies with an `av-state` TAGMSG carrying the session id —
    /// watch for it with [`crate::av::parse_av_state`] applied to
    /// incoming [`Event::TagMsg`](crate::event::Event::TagMsg) tags.
    /// `instance` is a per-call id from [`crate::av::new_av_instance`].
    pub async fn av_start(&self, channel: &str, instance: &str, title: Option<&str>) -> Result<()> {
        self.send_tagmsg(channel, crate::av::av_start_tags(instance, title))
            .await
    }

    /// Join the active AV call in `channel`. `session_id` is the id from
    /// the channel's `av-state` broadcast.
    pub async fn av_join(&self, channel: &str, session_id: &str, instance: &str) -> Result<()> {
        self.send_tagmsg(channel, crate::av::av_join_tags(session_id, instance))
            .await
    }

    /// Leave an AV call.
    pub async fn av_leave(&self, channel: &str, session_id: &str, instance: &str) -> Result<()> {
        self.send_tagmsg(channel, crate::av::av_leave_tags(session_id, instance))
            .await
    }

    /// Send a reaction to a target (channel or user).
    /// Falls back to PRIVMSG for plain clients.
    pub async fn send_reaction(
        &self,
        target: &str,
        reaction: &crate::media::Reaction,
    ) -> Result<()> {
        self.send_tagmsg(target, reaction.to_tags()).await
    }

    /// Send a link preview as a tagged message.
    pub async fn send_link_preview(
        &self,
        target: &str,
        preview: &crate::media::LinkPreview,
    ) -> Result<()> {
        let fallback = match (&preview.title, &preview.description) {
            (Some(t), Some(d)) => format!("🔗 {} — {} ({})", t, d, preview.url),
            (Some(t), None) => format!("🔗 {} ({})", t, preview.url),
            _ => format!("🔗 {}", preview.url),
        };
        self.send_tagged(target, &fallback, preview.to_tags()).await
    }

    // ── Convenience helpers ──

    /// Send a reply to a specific message (adds +reply tag).
    pub async fn reply(&self, target: &str, msgid: &str, text: &str) -> Result<()> {
        let mut tags = std::collections::HashMap::new();
        tags.insert("+reply".to_string(), msgid.to_string());
        self.send_tagged(target, text, tags).await
    }

    /// Send a reply in a thread (same as reply — thread parent is the msgid).
    pub async fn reply_in_thread(
        &self,
        target: &str,
        parent_msgid: &str,
        text: &str,
    ) -> Result<()> {
        self.reply(target, parent_msgid, text).await
    }

    /// Send a typing indicator start.
    pub async fn typing_start(&self, target: &str) -> Result<()> {
        let mut tags = std::collections::HashMap::new();
        tags.insert("+typing".to_string(), "active".to_string());
        self.send_tagmsg(target, tags).await
    }

    /// Send a typing indicator stop.
    pub async fn typing_stop(&self, target: &str) -> Result<()> {
        let mut tags = std::collections::HashMap::new();
        tags.insert("+typing".to_string(), "done".to_string());
        self.send_tagmsg(target, tags).await
    }

    /// Join multiple channels at once.
    pub async fn join_many(&self, channels: &[&str]) -> Result<()> {
        if channels.is_empty() {
            return Ok(());
        }
        // IRC allows comma-separated JOIN
        let joined = channels.join(",");
        self.raw(&format!("JOIN {joined}")).await
    }

    /// Set a channel mode. Examples: `mode("#chan", "+o", Some("nick"))`.
    pub async fn mode(&self, channel: &str, flags: &str, arg: Option<&str>) -> Result<()> {
        match arg {
            Some(a) => self.raw(&format!("MODE {channel} {flags} {a}")).await,
            None => self.raw(&format!("MODE {channel} {flags}")).await,
        }
    }

    /// Request latest N messages of history (CHATHISTORY LATEST).
    pub async fn history_latest(&self, target: &str, count: usize) -> Result<()> {
        self.raw(&format!("CHATHISTORY LATEST {target} * {count}"))
            .await
    }

    /// Request N messages before a given msgid (CHATHISTORY BEFORE).
    pub async fn history_before(&self, target: &str, msgid: &str, count: usize) -> Result<()> {
        self.raw(&format!(
            "CHATHISTORY BEFORE {target} msgid={msgid} {count}"
        ))
        .await
    }

    /// Request N messages after a given msgid (CHATHISTORY AFTER).
    pub async fn history_after(&self, target: &str, msgid: &str, count: usize) -> Result<()> {
        self.raw(&format!("CHATHISTORY AFTER {target} msgid={msgid} {count}"))
            .await
    }

    /// Request DM conversation list (CHATHISTORY TARGETS).
    pub async fn chathistory_targets(&self, limit: usize) -> Result<()> {
        self.raw(&format!("CHATHISTORY TARGETS * * {limit}")).await
    }

    /// Send a reaction emoji to a specific message.
    pub async fn react(&self, target: &str, emoji: &str, msgid: &str) -> Result<()> {
        let mut tags = std::collections::HashMap::new();
        tags.insert("+react".to_string(), emoji.to_string());
        tags.insert("+reply".to_string(), msgid.to_string());
        self.send_tagmsg(target, tags).await
    }

    /// Remove a reaction emoji you previously added to a message.
    ///
    /// The mirror of [`react`](Self::react): same target, same emoji, same
    /// message. The removal is a mutation like any other — it is signed and
    /// filed under an event id of its own, so history records who withdrew
    /// the reaction rather than silently losing that it was ever there.
    pub async fn unreact(&self, target: &str, emoji: &str, msgid: &str) -> Result<()> {
        let mut tags = std::collections::HashMap::new();
        tags.insert("+freeq.at/unreact".to_string(), emoji.to_string());
        tags.insert("+reply".to_string(), msgid.to_string());
        self.send_tagmsg(target, tags).await
    }

    /// Edit a previously sent message.
    pub async fn edit_message(
        &self,
        target: &str,
        original_msgid: &str,
        new_text: &str,
    ) -> Result<()> {
        let mut tags = std::collections::HashMap::new();
        tags.insert("+draft/edit".to_string(), original_msgid.to_string());
        self.send_tagged(target, new_text, tags).await
    }

    /// Delete a previously sent message (via TAGMSG).
    pub async fn delete_message(&self, target: &str, msgid: &str) -> Result<()> {
        let mut tags = std::collections::HashMap::new();
        tags.insert("+draft/delete".to_string(), msgid.to_string());
        self.send_tagmsg(target, tags).await
    }

    /// Pin a message in a channel.
    pub async fn pin(&self, channel: &str, msgid: &str) -> Result<()> {
        self.raw(&format!("PIN {channel} {msgid}")).await
    }

    /// Unpin a message in a channel.
    pub async fn unpin(&self, channel: &str, msgid: &str) -> Result<()> {
        self.raw(&format!("UNPIN {channel} {msgid}")).await
    }

    /// Set the channel topic.
    pub async fn topic(&self, channel: &str, topic: &str) -> Result<()> {
        self.raw(&format!("TOPIC {channel} :{topic}")).await
    }

    /// Ask the server who `nick` is.
    ///
    /// The answer arrives asynchronously: the account binding in RPL_WHOISACCOUNT
    /// (330) surfaces as [`Event::MemberDid`](crate::event::Event::MemberDid), the
    /// rest as [`Event::WhoisReply`](crate::event::Event::WhoisReply). Callers that
    /// need the DID before sending — a first DM to a bare nick — watch for the
    /// former.
    pub async fn whois(&self, nick: &str) -> Result<()> {
        self.raw(&format!("WHOIS {nick}")).await
    }

    // ── Read markers (draft/read-marker) ──────────────────────────────

    /// Set the cross-device read marker for `target` to `timestamp`.
    ///
    /// `timestamp` must be ISO 8601 with millisecond precision and a `Z`
    /// suffix, exactly as in the `server-time` extension
    /// (`YYYY-MM-DDThh:mm:ss.sssZ`). The server only moves the marker forward:
    /// a stale timestamp is ignored and the server replies with the current
    /// (newer) value. Either way the reply arrives as [`Event::ReadMarker`],
    /// and — for DID-authenticated sessions — the same update is pushed to your
    /// other connected devices.
    pub async fn mark_read(&self, target: &str, timestamp: &str) -> Result<()> {
        self.raw(&format!("MARKREAD {target} timestamp={timestamp}"))
            .await
    }

    /// Query the current read marker for `target`. The answer arrives as
    /// [`Event::ReadMarker`] with `timestamp: None` when no marker has been set.
    pub async fn get_read_marker(&self, target: &str) -> Result<()> {
        self.raw(&format!("MARKREAD {target}")).await
    }

    // ── Agent-native methods ─────────────────────────────────────────

    /// Register this connection as an agent (or external_agent).
    pub async fn register_agent(&self, class: &str) -> Result<()> {
        self.raw(&format!("AGENT REGISTER :class={class}")).await
    }

    /// Submit a provenance declaration (JSON value, will be base64url-encoded).
    pub async fn submit_provenance(&self, provenance: &serde_json::Value) -> Result<()> {
        let json = serde_json::to_vec(provenance)?;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&json);
        self.raw(&format!("PROVENANCE :{encoded}")).await
    }

    /// Update structured agent presence.
    pub async fn set_presence(
        &self,
        state: &str,
        status: Option<&str>,
        task: Option<&str>,
    ) -> Result<()> {
        let mut parts = vec![format!("state={state}")];
        if let Some(s) = status {
            parts.push(format!("status={s}"));
        }
        if let Some(t) = task {
            parts.push(format!("task={t}"));
        }
        self.raw(&format!("PRESENCE :{}", parts.join(";"))).await
    }

    /// Send a heartbeat with the given state and TTL (seconds).
    pub async fn send_heartbeat(&self, state: &str, ttl: u64) -> Result<()> {
        self.raw(&format!("HEARTBEAT :state={state};ttl={ttl}"))
            .await
    }

    /// Request approval for a capability in a channel.
    pub async fn request_approval(
        &self,
        channel: &str,
        capability: &str,
        resource: Option<&str>,
    ) -> Result<()> {
        let resource_part = resource
            .map(|r| format!(";resource={r}"))
            .unwrap_or_default();
        self.raw(&format!(
            "APPROVAL_REQUEST {channel} :{capability}{resource_part}"
        ))
        .await
    }

    /// Pause an agent (must be op in shared channel).
    pub async fn pause_agent(&self, nick: &str, reason: Option<&str>) -> Result<()> {
        match reason {
            Some(r) => self.raw(&format!("AGENT PAUSE {nick} :{r}")).await,
            None => self.raw(&format!("AGENT PAUSE {nick}")).await,
        }
    }

    /// Resume an agent (must be op in shared channel).
    pub async fn resume_agent(&self, nick: &str) -> Result<()> {
        self.raw(&format!("AGENT RESUME {nick}")).await
    }

    /// Revoke an agent (must be op in shared channel).
    pub async fn revoke_agent(&self, nick: &str, reason: Option<&str>) -> Result<()> {
        match reason {
            Some(r) => self.raw(&format!("AGENT REVOKE {nick} :{r}")).await,
            None => self.raw(&format!("AGENT REVOKE {nick}")).await,
        }
    }

    /// Approve an agent's pending capability request.
    pub async fn approve_agent(&self, nick: &str, capability: &str) -> Result<()> {
        self.raw(&format!("AGENT APPROVE {nick} {capability}"))
            .await
    }

    /// Deny an agent's pending capability request.
    pub async fn deny_agent(
        &self,
        nick: &str,
        capability: &str,
        reason: Option<&str>,
    ) -> Result<()> {
        match reason {
            Some(r) => {
                self.raw(&format!("AGENT DENY {nick} {capability} :{r}"))
                    .await
            }
            None => self.raw(&format!("AGENT DENY {nick} {capability}")).await,
        }
    }

    // ── Phase 3: Coordination events ────────────────────────────────

    /// Emit a typed coordination event to a channel.
    /// Sends both a TAGMSG (structured, for rich clients) and PRIVMSG (human-readable).
    ///
    /// Against a server that verifies documents the TAGMSG is signed over its
    /// own coordination document and filed under a signer-minted ULID; against
    /// one that doesn't, the pair is byte-for-byte what a pre-signing client
    /// sent, legacy id and all. Either way the returned id is the id the
    /// server files, because callers reference it.
    pub async fn emit_event(
        &self,
        channel: &str,
        event_type: &str,
        payload_json: &str,
        ref_id: Option<&str>,
        human_text: &str,
    ) -> Result<String> {
        self.emit_event_with_evidence(channel, event_type, payload_json, ref_id, None, human_text)
            .await
    }

    /// [`Self::emit_event`], plus the evidence type an `evidence_attach`
    /// carries in `+freeq.at/evidence-type`.
    ///
    /// Public because it is the only way to send that tag: the helper that
    /// used to reach it now sends an act event, and the older family stays
    /// open to anyone still emitting it.
    pub async fn emit_event_with_evidence(
        &self,
        channel: &str,
        event_type: &str,
        payload_json: &str,
        ref_id: Option<&str>,
        evidence_type: Option<&str>,
        human_text: &str,
    ) -> Result<String> {
        // Decided here, not at the wire, because the id is returned now: a
        // signed event is filed under the ULID its signature covers, an
        // unsigned one under the legacy id the server reads from `msgid`.
        let signs = self.caps_acked.lock().acked.contains(MSGSIG_CAP);
        let event_id = if signs {
            crate::chatsig::new_event_id()
        } else {
            legacy_event_id()
        };
        self.cmd_tx
            .send(Command::CoordinationEvent {
                channel: channel.to_string(),
                event_id: event_id.clone(),
                event_type: event_type.to_string(),
                payload: payload_json.replace(';', "%3B").replace(' ', "%20"),
                ref_id: ref_id.map(str::to_string),
                evidence_type: evidence_type.map(str::to_string),
                human_text: human_text.to_string(),
            })
            .await?;
        Ok(event_id)
    }

    /// Open a task and take it, returning the task's id.
    ///
    /// Kept as a thin wrapper over [`ClientHandle::send_act`]: it opens a
    /// `handoff` directed at the sender's own DID and immediately accepts it,
    /// which is the two-event act spelling of "I have work and I am doing
    /// it". The returned id is the offer's — the id every later move on the
    /// task carries.
    ///
    /// Deprecated: build the tags with [`crate::act::act_tags`] and send them
    /// with [`ClientHandle::send_act`], which lets you offer work to somebody
    /// else, set a deadline, or leave the offer open for anyone to claim.
    pub async fn create_task(&self, channel: &str, description: &str) -> Result<String> {
        warn_deprecated_once(&CREATE_TASK_WARNED, CREATE_TASK_DEPRECATED);
        let did = self.act_actor()?;
        let task_id = self
            .send_act(
                channel,
                crate::act::act_tags(
                    "handoff",
                    "offer",
                    None,
                    &did,
                    &[("title", description), ("to", &did)],
                ),
                None,
            )
            .await?;
        self.send_act(
            channel,
            crate::act::act_tags("handoff", "accept", Some(&task_id), &did, &[]),
            None,
        )
        .await?;
        Ok(task_id)
    }

    /// Report progress on a task.
    ///
    /// Kept as a thin wrapper over [`ClientHandle::send_act`]: a `progress`
    /// step whose `act-note` reads "<phase>: <summary>", the two fields the
    /// older event split apart.
    ///
    /// Deprecated: build the tags with [`crate::act::act_tags`] and send them
    /// with [`ClientHandle::send_act`].
    pub async fn update_task(
        &self,
        channel: &str,
        task_id: &str,
        phase: &str,
        summary: &str,
    ) -> Result<()> {
        warn_deprecated_once(&UPDATE_TASK_WARNED, UPDATE_TASK_DEPRECATED);
        let did = self.act_actor()?;
        self.send_act(
            channel,
            crate::act::act_tags(
                "handoff",
                "progress",
                Some(task_id),
                &did,
                &[("note", &format!("{phase}: {summary}"))],
            ),
            None,
        )
        .await?;
        Ok(())
    }

    /// Complete a task.
    ///
    /// Kept as a thin wrapper over [`ClientHandle::send_act`]: a `complete`
    /// carrying the summary as `act-note` and any result URL as `act-ctx`.
    ///
    /// Deprecated: build the tags with [`crate::act::act_tags`] and send them
    /// with [`ClientHandle::send_act`].
    pub async fn complete_task(
        &self,
        channel: &str,
        task_id: &str,
        summary: &str,
        url: Option<&str>,
    ) -> Result<()> {
        warn_deprecated_once(&COMPLETE_TASK_WARNED, COMPLETE_TASK_DEPRECATED);
        let did = self.act_actor()?;
        let mut fields: Vec<(&str, &str)> = vec![("note", summary)];
        if let Some(u) = url {
            fields.push(("ctx", u));
        }
        self.send_act(
            channel,
            crate::act::act_tags("handoff", "complete", Some(task_id), &did, &fields),
            None,
        )
        .await?;
        Ok(())
    }

    /// Fail a task.
    ///
    /// Kept as a thin wrapper over [`ClientHandle::send_act`]: a `fail`
    /// carrying the error as `act-note`.
    ///
    /// Deprecated: build the tags with [`crate::act::act_tags`] and send them
    /// with [`ClientHandle::send_act`].
    pub async fn fail_task(&self, channel: &str, task_id: &str, error: &str) -> Result<()> {
        warn_deprecated_once(&FAIL_TASK_WARNED, FAIL_TASK_DEPRECATED);
        let did = self.act_actor()?;
        self.send_act(
            channel,
            crate::act::act_tags("handoff", "fail", Some(task_id), &did, &[("note", error)]),
            None,
        )
        .await?;
        Ok(())
    }

    /// Attach evidence to a task.
    ///
    /// Kept as a thin wrapper over [`ClientHandle::send_act`]: a `progress`
    /// carrying the materials as `act-ctx` and, whenever the content can be
    /// read, a hash of them as `act-ctx-h` — so what is fetched later is
    /// checkable against what was signed. `evidence_type` and `summary` ride
    /// together in `act-note`, the way [`ClientHandle::update_task`] carries
    /// its phase.
    ///
    /// Deprecated: build the tags with [`crate::act::act_tags`] and send them
    /// with [`ClientHandle::send_act`], hashing your own content.
    pub async fn attach_evidence(
        &self,
        channel: &str,
        task_id: &str,
        evidence_type: &str,
        summary: &str,
        evidence: Evidence<'_>,
    ) -> Result<()> {
        warn_deprecated_once(&ATTACH_EVIDENCE_WARNED, ATTACH_EVIDENCE_DEPRECATED);
        let did = self.act_actor()?;
        let (reference, hash) = evidence.reference_and_hash().await;
        let note = format!("{evidence_type}: {summary}");
        let mut fields: Vec<(&str, &str)> = vec![("note", &note)];
        if let Some(r) = reference {
            fields.push(("ctx", r));
        }
        if let Some(h) = hash.as_deref() {
            fields.push(("ctx-h", h));
        }
        self.send_act(
            channel,
            crate::act::act_tags("handoff", "progress", Some(task_id), &did, &fields),
            None,
        )
        .await?;
        Ok(())
    }

    /// The DID a wrapper's events act as. An act event must name its actor,
    /// and a session that never authenticated has none to name.
    fn act_actor(&self) -> Result<String> {
        self.authenticated_did()
            .ok_or_else(|| anyhow::anyhow!(ACT_UNSIGNABLE))
    }

    // ── Phase 4: Manifests and Spawning ────────────────────────────

    /// Submit an agent manifest (base64-encoded TOML).
    pub async fn submit_manifest(&self, toml_content: &str) -> Result<()> {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(toml_content.as_bytes());
        self.raw(&format!("AGENT MANIFEST {encoded}")).await
    }

    /// Spawn a child agent in a channel.
    pub async fn spawn_agent(
        &self,
        channel: &str,
        nick: &str,
        capabilities: &[&str],
        ttl_seconds: Option<u64>,
        task_ref: Option<&str>,
    ) -> Result<()> {
        let mut params = format!("nick={nick}");
        if !capabilities.is_empty() {
            params.push_str(&format!(";capabilities={}", capabilities.join(",")));
        }
        if let Some(ttl) = ttl_seconds {
            params.push_str(&format!(";ttl={ttl}"));
        }
        if let Some(task) = task_ref {
            params.push_str(&format!(";task={task}"));
        }
        self.raw(&format!("AGENT SPAWN {channel} :{params}")).await
    }

    /// Despawn a child agent.
    pub async fn despawn_agent(&self, nick: &str) -> Result<()> {
        self.raw(&format!("AGENT DESPAWN {nick}")).await
    }

    /// Send a message as a spawned child agent.
    pub async fn send_as_child(&self, child_nick: &str, channel: &str, text: &str) -> Result<()> {
        self.raw(&format!("AGENT MSG {child_nick} {channel} :{text}"))
            .await
    }

    // ── Phase 5: Economic Controls ─────────────────────────────────

    /// Report spend for the current action.
    pub async fn report_spend(
        &self,
        channel: &str,
        amount: f64,
        unit: &str,
        description: &str,
        task_ref: Option<&str>,
    ) -> Result<()> {
        let mut params = format!("amount={amount:.6};unit={unit};desc={description}");
        if let Some(task) = task_ref {
            params.push_str(&format!(";task={task}"));
        }
        self.raw(&format!("SPEND {channel} :{params}")).await
    }

    /// Set a channel budget (must be channel op).
    pub async fn set_budget(
        &self,
        channel: &str,
        max_amount: f64,
        unit: &str,
        period: &str,
        sponsor_did: &str,
    ) -> Result<()> {
        self.raw(&format!(
            "BUDGET {channel} :max={max_amount};unit={unit};period={period};sponsor={sponsor_did}"
        ))
        .await
    }

    /// Query channel budget status.
    pub async fn query_budget(&self, channel: &str) -> Result<()> {
        self.raw(&format!("BUDGET {channel}")).await
    }

    /// Start automatic heartbeat in a background task.
    /// Returns a handle that stops the heartbeat when dropped.
    pub fn start_heartbeat(&self, interval: std::time::Duration) -> tokio::task::JoinHandle<()> {
        let handle = self.clone();
        let ttl = interval.as_secs() * 2;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                if handle.send_heartbeat("active", ttl).await.is_err() {
                    break; // Connection closed
                }
            }
        })
    }
}

/// Establish TCP (and optionally TLS) connection to the server.
///
/// This is done **before** the TUI starts so that connection errors
/// are visible on stderr. Returns the established connection for
/// `connect_with_stream` to use.
/// Cap any single transport-layer connect attempt at this duration. The
/// underlying OS TCP timeout on iOS/macOS is ~75s — that's the cliff that
/// produces the user-visible "Connecting…" hang on networks that drop the
/// SYN to port 6667 silently. 10s is long enough for any real network and
/// short enough to fall through to a WebSocket fallback in time.
pub const TRANSPORT_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub async fn establish_connection(config: &ConnectConfig) -> Result<EstablishedConnection> {
    config
        .validate()
        .map_err(|e| anyhow::anyhow!("invalid ConnectConfig: {e}"))?;

    // If a WebSocket URL is configured, prefer that transport. iOS sets this
    // so it can reach the server on networks that block port 6667.
    #[cfg(feature = "websocket")]
    if let Some(ref ws_url) = config.websocket_url {
        return establish_ws_connection(ws_url).await;
    }

    // Auto-detect TLS from port if not explicitly set
    let use_tls = config.tls || config.server_addr.ends_with(":6697");
    let mode = if use_tls { "TLS" } else { "plain" };

    tracing::debug!("Resolving {}...", config.server_addr);
    let tcp = match tokio::time::timeout(
        TRANSPORT_CONNECT_TIMEOUT,
        TcpStream::connect(&config.server_addr),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(anyhow::anyhow!(
                "TCP connect to {} failed: {e}",
                config.server_addr
            ));
        }
        Err(_) => {
            return Err(anyhow::anyhow!(
                "TCP connect to {} timed out after {}s",
                config.server_addr,
                TRANSPORT_CONNECT_TIMEOUT.as_secs()
            ));
        }
    };
    tracing::debug!("TCP connected to {} ({mode})", config.server_addr);

    if use_tls {
        let tls_config = if config.tls_insecure {
            tracing::debug!("TLS: insecure mode (skipping cert verification)");
            rustls_insecure_config()
        } else {
            tracing::debug!("TLS: verifying server certificate...");
            rustls_default_config()
        };
        let connector = TlsConnector::from(Arc::new(tls_config));
        let server_name = config.server_addr.split(':').next().unwrap_or("localhost");
        let dns_name = rustls::pki_types::ServerName::try_from(server_name.to_string())?;
        let tls_stream = connector.connect(dns_name, tcp).await.map_err(|e| {
            let hint = if format!("{e}").contains("UnknownIssuer") {
                " (the server's certificate chain may be incomplete — try --tls-insecure to skip verification, or ensure the server sends its full certificate chain including intermediates)"
            } else {
                ""
            };
            anyhow::anyhow!("TLS handshake with {} failed: {e}{hint}", config.server_addr)
        })?;
        tracing::debug!("TLS handshake complete");
        Ok(EstablishedConnection::Tls(tls_stream))
    } else {
        Ok(EstablishedConnection::Plain(tcp))
    }
}

/// A connection that has completed TCP (and optionally TLS) but hasn't
/// started IRC registration yet.
pub enum EstablishedConnection {
    Plain(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
    /// Iroh QUIC connection (already encrypted, NAT-traversing).
    #[cfg(feature = "iroh-transport")]
    Iroh(tokio::io::DuplexStream),
    /// WebSocket connection (encrypted via TLS for `wss://`). The client
    /// speaks raw IRC line bytes; the bridge tasks frame them as
    /// WebSocket text messages and unframe inbound messages identically.
    /// Reuses the same `DuplexStream` plumbing as Iroh so `run_irc()`
    /// doesn't need to know which transport it's running over.
    #[cfg(feature = "websocket")]
    WebSocket(tokio::io::DuplexStream),
}

/// ALPN for IRC-over-iroh (must match server).
#[cfg(feature = "iroh-transport")]
pub const IROH_ALPN: &[u8] = b"freeq/iroh/1";

#[cfg(feature = "iroh-transport")]
/// Establish a connection to an IRC server via iroh.
///
/// `addr` is the iroh endpoint address string (EndpointAddr format).
pub async fn establish_iroh_connection(addr: &str) -> Result<EstablishedConnection> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tracing::debug!("Creating iroh endpoint...");
    let endpoint = iroh::Endpoint::bind(iroh::endpoint::presets::N0).await?;

    tracing::debug!("Connecting to iroh peer {addr}...");
    // Parse the endpoint ID (public key) and create an address.
    // Iroh's relay/discovery system handles finding the actual network path.
    let endpoint_id: iroh::EndpointId = addr
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid iroh endpoint ID '{addr}': {e}"))?;
    let endpoint_addr = iroh::EndpointAddr::new(endpoint_id);
    let conn = endpoint.connect(endpoint_addr, IROH_ALPN).await?;
    tracing::debug!("Iroh QUIC connection established (encrypted)");

    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to open bidirectional stream: {e}"))?;
    tracing::debug!("Bidirectional stream open, ready for IRC");

    // Bridge QUIC send/recv to a DuplexStream that the IRC handler can use.
    // irc_side goes to the IRC protocol handler.
    // bridge_side is shuttled to/from QUIC by two background tasks.
    let (irc_side, bridge_side) = tokio::io::duplex(16384);
    let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_side);

    // QUIC recv → bridge_write → IRC handler reads from irc_side
    tokio::spawn(async move {
        let mut recv = recv;
        let mut buf = vec![0u8; 4096];
        while let Ok(Some(n)) = recv.read(&mut buf).await {
            if bridge_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = bridge_write.shutdown().await;
    });

    // IRC handler writes to irc_side → bridge_read → QUIC send
    tokio::spawn(async move {
        let mut send = send;
        let mut buf = vec![0u8; 4096];
        loop {
            match bridge_read.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if send.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = send.finish();
    });

    // Keep endpoint + connection alive for the lifetime of the session
    tokio::spawn(async move {
        let _endpoint = endpoint;
        let _conn = conn;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    });

    Ok(EstablishedConnection::Iroh(irc_side))
}

/// Probe an IRC server for iroh endpoint ID via CAP LS.
///
/// Connects via TCP (or TLS for port 6697), sends CAP LS, reads the response,
/// extracts `iroh=<endpoint-id>` if present, and disconnects cleanly.
/// Returns `None` if the server doesn't advertise iroh.
///
/// This enables automatic iroh transport upgrade: connect cheap (TCP),
/// discover capabilities, reconnect optimal (iroh QUIC).
#[cfg(feature = "iroh-transport")]
pub async fn discover_iroh_id(server_addr: &str, tls: bool, tls_insecure: bool) -> Option<String> {
    use std::time::Duration;
    use tokio::time::timeout;

    let use_tls = tls || server_addr.ends_with(":6697");

    // Give the probe 5 seconds max
    let result = timeout(Duration::from_secs(5), async {
        let tcp = TcpStream::connect(server_addr).await.ok()?;

        if use_tls {
            let tls_config = if tls_insecure {
                rustls_insecure_config()
            } else {
                rustls_default_config()
            };
            let connector = TlsConnector::from(Arc::new(tls_config));
            let host = server_addr.split(':').next().unwrap_or("localhost");
            let dns_name = rustls::pki_types::ServerName::try_from(host.to_string()).ok()?;
            let tls_stream = connector.connect(dns_name, tcp).await.ok()?;
            probe_cap_ls(tls_stream).await
        } else {
            probe_cap_ls(tcp).await
        }
    })
    .await;

    result.ok().flatten()
}

/// Send CAP LS and parse iroh endpoint ID from response.
#[cfg(feature = "iroh-transport")]
async fn probe_cap_ls<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: S,
) -> Option<String> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);

    // Send CAP LS and a throwaway NICK/USER so the server doesn't time us out
    writer
        .write_all(b"CAP LS 302\r\nNICK _probe\r\nUSER _probe 0 * :probe\r\n")
        .await
        .ok()?;

    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.ok()?;
        if n == 0 {
            return None;
        }

        // Look for CAP * LS :...
        if line.contains("CAP") && line.contains("LS") {
            // Find iroh=<id> in the caps string
            for token in line.split_whitespace() {
                if let Some(id) = token.strip_prefix("iroh=") {
                    // Clean up: send QUIT
                    let _ = writer.write_all(b"QUIT\r\n").await;
                    let _ = writer.shutdown().await;
                    return Some(id.trim().to_string());
                }
            }
            // Server responded to CAP LS but no iroh — done
            let _ = writer.write_all(b"QUIT\r\n").await;
            let _ = writer.shutdown().await;
            return None;
        }
    }
}

/// Connect using an already-established connection.
///
/// Returns a handle for sending commands and a receiver for events.
/// The IRC protocol runs in a spawned task.
pub fn connect_with_stream(
    conn: EstablishedConnection,
    config: ConnectConfig,
    signer: Option<Arc<dyn ChallengeSigner>>,
) -> (ClientHandle, mpsc::Receiver<Event>) {
    let (event_tx, event_rx) = mpsc::channel(4096);
    let (cmd_tx, cmd_rx) = mpsc::channel(256);
    let echo_registry: EchoRegistry = std::sync::Arc::new(parking_lot::Mutex::new(HashMap::new()));
    let caps_acked: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
    let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));

    let handle = ClientHandle {
        cmd_tx: cmd_tx.clone(),
        echo_registry: echo_registry.clone(),
        caps_acked: caps_acked.clone(),
        did_maps: did_maps.clone(),
    };

    let echo_reg = echo_registry.clone();
    let caps_for_loop = caps_acked.clone();
    let maps_for_loop = did_maps.clone();
    let self_tx = cmd_tx.downgrade();
    tokio::spawn(async move {
        let _ = event_tx.send(Event::Connected).await;
        let result = match conn {
            EstablishedConnection::Plain(tcp) => {
                let (reader, writer) = tokio::io::split(tcp);
                run_irc(
                    BufReader::new(reader),
                    writer,
                    &config,
                    signer,
                    event_tx.clone(),
                    cmd_rx,
                    self_tx.clone(),
                    echo_reg,
                    caps_for_loop,
                    maps_for_loop,
                )
                .await
            }
            EstablishedConnection::Tls(tls) => {
                let (reader, writer) = tokio::io::split(tls);
                run_irc(
                    BufReader::new(reader),
                    writer,
                    &config,
                    signer,
                    event_tx.clone(),
                    cmd_rx,
                    self_tx.clone(),
                    echo_reg,
                    caps_for_loop,
                    maps_for_loop,
                )
                .await
            }
            #[cfg(feature = "iroh-transport")]
            EstablishedConnection::Iroh(duplex) => {
                let (reader, writer) = tokio::io::split(duplex);
                run_irc(
                    BufReader::new(reader),
                    writer,
                    &config,
                    signer,
                    event_tx.clone(),
                    cmd_rx,
                    self_tx.clone(),
                    echo_reg,
                    caps_for_loop,
                    maps_for_loop,
                )
                .await
            }
            #[cfg(feature = "websocket")]
            EstablishedConnection::WebSocket(duplex) => {
                let (reader, writer) = tokio::io::split(duplex);
                run_irc(
                    BufReader::new(reader),
                    writer,
                    &config,
                    signer,
                    event_tx.clone(),
                    cmd_rx,
                    self_tx.clone(),
                    echo_reg,
                    caps_for_loop,
                    maps_for_loop,
                )
                .await
            }
        };
        if let Err(e) = result {
            let _ = event_tx
                .send(Event::Disconnected {
                    reason: e.to_string(),
                })
                .await;
        }
    });

    (handle, event_rx)
}

/// Connect to an IRC server and run the client.
///
/// Returns a handle for sending commands and a receiver for events.
/// The connection runs in a spawned task.
///
/// Note: prefer `establish_connection` + `connect_with_stream` for better
/// error reporting (connection errors happen before the TUI starts).
pub fn connect(
    config: ConnectConfig,
    signer: Option<Arc<dyn ChallengeSigner>>,
) -> (ClientHandle, mpsc::Receiver<Event>) {
    let (event_tx, event_rx) = mpsc::channel(4096);
    let (cmd_tx, cmd_rx) = mpsc::channel(256);
    let echo_registry: EchoRegistry = std::sync::Arc::new(parking_lot::Mutex::new(HashMap::new()));
    let caps_acked: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
    let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));

    let handle = ClientHandle {
        cmd_tx: cmd_tx.clone(),
        echo_registry: echo_registry.clone(),
        caps_acked: caps_acked.clone(),
        did_maps: did_maps.clone(),
    };

    let echo_reg = echo_registry.clone();
    let caps_for_loop = caps_acked.clone();
    let maps_for_loop = did_maps.clone();
    let self_tx = cmd_tx.downgrade();
    tokio::spawn(async move {
        if let Err(e) = run_client(
            config,
            signer,
            event_tx.clone(),
            cmd_rx,
            self_tx,
            echo_reg,
            caps_for_loop,
            maps_for_loop,
        )
        .await
        {
            let _ = event_tx
                .send(Event::Disconnected {
                    reason: e.to_string(),
                })
                .await;
        }
    });

    (handle, event_rx)
}

async fn run_client(
    config: ConnectConfig,
    signer: Option<Arc<dyn ChallengeSigner>>,
    event_tx: mpsc::Sender<Event>,
    cmd_rx: mpsc::Receiver<Command>,
    self_tx: mpsc::WeakSender<Command>,
    echo_registry: EchoRegistry,
    caps_acked: CapsAcked,
    did_maps: DidMaps,
) -> Result<()> {
    let conn = establish_connection(&config).await?;
    let _ = event_tx.send(Event::Connected).await;
    match conn {
        EstablishedConnection::Plain(tcp) => {
            let (reader, writer) = tokio::io::split(tcp);
            run_irc(
                BufReader::new(reader),
                writer,
                &config,
                signer,
                event_tx,
                cmd_rx,
                self_tx.clone(),
                echo_registry,
                caps_acked,
                did_maps,
            )
            .await
        }
        EstablishedConnection::Tls(tls) => {
            let (reader, writer) = tokio::io::split(tls);
            run_irc(
                BufReader::new(reader),
                writer,
                &config,
                signer,
                event_tx,
                cmd_rx,
                self_tx.clone(),
                echo_registry,
                caps_acked,
                did_maps,
            )
            .await
        }
        #[cfg(feature = "iroh-transport")]
        EstablishedConnection::Iroh(duplex) => {
            let (reader, writer) = tokio::io::split(duplex);
            run_irc(
                BufReader::new(reader),
                writer,
                &config,
                signer,
                event_tx,
                cmd_rx,
                self_tx.clone(),
                echo_registry,
                caps_acked,
                did_maps,
            )
            .await
        }
        #[cfg(feature = "websocket")]
        EstablishedConnection::WebSocket(duplex) => {
            let (reader, writer) = tokio::io::split(duplex);
            run_irc(
                BufReader::new(reader),
                writer,
                &config,
                signer,
                event_tx,
                cmd_rx,
                self_tx.clone(),
                echo_registry,
                caps_acked,
                did_maps,
            )
            .await
        }
    }
}

/// Connect via WebSocket and bridge the framed transport to a `DuplexStream`
/// that `run_irc()` reads/writes as plain IRC bytes.
///
/// The server-side counterpart is `freeq-server/src/web.rs::bridge_ws()`,
/// which terminates the WebSocket and feeds bytes into the same IRC handler
/// it uses for raw TCP. Here we do the mirror: outbound bytes from
/// `run_irc` are wrapped in `WsMessage::Text`, and inbound text/binary
/// frames are written back into the duplex.
#[cfg(feature = "websocket")]
async fn establish_ws_connection(url: &str) -> Result<EstablishedConnection> {
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    // The rustls default crypto provider must be installed before any TLS
    // handshake — including the one tokio-tungstenite does internally for
    // wss://. The TCP-with-TLS path covers this in `rustls_default_config()`,
    // but the WebSocket path bypasses that helper, so the install was being
    // skipped and the wss handshake silently hung.
    install_crypto_provider();

    tracing::debug!("Connecting WebSocket {url}...");
    let connect_result = tokio::time::timeout(
        TRANSPORT_CONNECT_TIMEOUT,
        tokio_tungstenite::connect_async(url),
    )
    .await;
    let (ws, _resp) = match connect_result {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => return Err(anyhow::anyhow!("WebSocket connect to {url} failed: {e}")),
        Err(_) => {
            return Err(anyhow::anyhow!(
                "WebSocket connect to {url} timed out after {}s",
                TRANSPORT_CONNECT_TIMEOUT.as_secs()
            ));
        }
    };
    tracing::debug!("WebSocket connected: {url}");

    // 64 KiB matches the JS transport's bufferedAmount threshold and gives
    // both directions room without unbounded memory.
    let (client_side, bridge_side) = tokio::io::duplex(65_536);
    let (mut bridge_reader, mut bridge_writer) = tokio::io::split(bridge_side);
    let (mut ws_writer, mut ws_reader) = ws.split();

    // Wire framing: mirror what `freeq-server/src/web.rs::bridge_ws()` does
    // on the server side. One WebSocket text frame == one IRC line without
    // its trailing CRLF. The server appends `\r\n` on receive and strips it
    // before forwarding outbound frames; we do the symmetric thing here.

    // Outbound: read CRLF-terminated lines from `run_irc`'s write half and
    // emit each as its own WS text frame (without the CRLF).
    tokio::spawn(async move {
        tracing::info!("WS: outbound bridge task started");
        let mut buf = vec![0u8; 4096];
        let mut line_buf: Vec<u8> = Vec::new();
        let mut frames_out: u64 = 0;
        loop {
            match bridge_reader.read(&mut buf).await {
                Ok(0) => {
                    tracing::warn!(frames_out, "WS: outbound EOF on bridge_read");
                    break;
                }
                Ok(n) => {
                    line_buf.extend_from_slice(&buf[..n]);
                    while let Some(pos) = line_buf.windows(2).position(|w| w == b"\r\n") {
                        let line = String::from_utf8_lossy(&line_buf[..pos]).into_owned();
                        line_buf.drain(..pos + 2);
                        frames_out += 1;
                        let preview: String = line.chars().take(80).collect();
                        tracing::debug!(n = frames_out, preview = %preview, "WS: → text frame");
                        if let Err(e) = ws_writer.send(WsMessage::Text(line.into())).await {
                            tracing::warn!("WS: outbound send error: {e}");
                            return;
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("WS: bridge_read error: {e}");
                    break;
                }
            }
        }
        tracing::warn!(frames_out, "WS: outbound bridge task ending");
        let _ = ws_writer.close().await;
    });

    // Inbound: each WS text frame is one IRC line without CRLF — append
    // CRLF before writing into the duplex so `run_irc`'s line reader sees
    // properly terminated lines and doesn't hang waiting for `\n`.
    tokio::spawn(async move {
        tracing::info!("WS: inbound bridge task started");
        let mut frames_in: u64 = 0;
        while let Some(msg) = ws_reader.next().await {
            let mut bytes = match msg {
                Ok(WsMessage::Text(t)) => {
                    frames_in += 1;
                    let preview: String = t.chars().take(80).collect();
                    tracing::debug!(n = frames_in, len = t.len(), preview = %preview, "WS: ← text frame");
                    t.as_bytes().to_vec()
                }
                Ok(WsMessage::Binary(b)) => {
                    frames_in += 1;
                    tracing::debug!(n = frames_in, len = b.len(), "WS: ← binary frame");
                    b.to_vec()
                }
                Ok(WsMessage::Ping(_)) | Ok(WsMessage::Pong(_)) | Ok(WsMessage::Frame(_)) => {
                    continue;
                }
                Ok(WsMessage::Close(c)) => {
                    tracing::warn!(close = ?c, "WS: ← close frame");
                    break;
                }
                Err(e) => {
                    tracing::warn!("WS: read error: {e}");
                    break;
                }
            };
            if !bytes.ends_with(b"\r\n") {
                bytes.extend_from_slice(b"\r\n");
            }
            if let Err(e) = bridge_writer.write_all(&bytes).await {
                tracing::warn!("WS: bridge_write error: {e}");
                break;
            }
        }
        tracing::warn!(frames_in, "WS: inbound bridge task ending");
        let _ = bridge_writer.shutdown().await;
    });

    Ok(EstablishedConnection::WebSocket(client_side))
}

fn install_crypto_provider() {
    // Install a crypto provider for rustls.
    // ring is preferred (works on iOS); aws-lc-rs is the default on desktop.
    #[cfg(feature = "ring")]
    {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    #[cfg(all(feature = "aws-lc-rs", not(feature = "ring")))]
    {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

fn rustls_default_config() -> rustls::ClientConfig {
    install_crypto_provider();

    let mut root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    // Also load the system's native certificate store (covers CAs not in
    // Mozilla's bundle, e.g. corporate/Sectigo intermediates).
    let native = rustls_native_certs::load_native_certs();
    if !native.errors.is_empty() {
        tracing::warn!("Errors loading native certificates: {:?}", native.errors);
    }
    let before = root_store.len();
    for cert in native.certs {
        let _ = root_store.add(cert);
    }
    let added = root_store.len() - before;
    if added > 0 {
        tracing::debug!("Loaded {added} native root certificates");
    }

    rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth()
}

fn rustls_insecure_config() -> rustls::ClientConfig {
    install_crypto_provider();
    rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
        .with_no_client_auth()
}

#[derive(Debug)]
struct InsecureVerifier;

impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_default()
    }
}

/// The key this connection signs with. With a store, the stored key, or a
/// fresh one saved into it, and the stored copy with it. Without a store, or
/// when the store fails, a fresh session key, as before stores existed, and
/// no stored copy.
fn session_signing_key(
    store: Option<&dyn crate::device_key::DeviceKeyStore>,
    did: &str,
) -> (
    ed25519_dalek::SigningKey,
    Option<crate::device_key::StoredDeviceKey>,
) {
    let fresh = || ed25519_dalek::SigningKey::generate(&mut rand::thread_rng());
    let Some(store) = store else {
        return (fresh(), None);
    };
    let stored = match store.load(did) {
        Ok(Some(stored)) => stored,
        Ok(None) => {
            let stored = crate::device_key::StoredDeviceKey::generate();
            if let Err(e) = store.save(did, &stored) {
                tracing::warn!(error = %e, "device key not saved; signing with a session key");
                return (ed25519_dalek::SigningKey::from_bytes(&stored.seed), None);
            }
            stored
        }
        Err(e) => {
            tracing::warn!(error = %e, "device key not loaded; signing with a session key");
            return (fresh(), None);
        }
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&stored.seed);
    (key, Some(stored))
}

/// A published key whose held answer is the origin server's was looked up
/// before its record was listed (a lookup made before it was published, or
/// one whose listing predates it). List the account once, so this client's
/// own lines read as published rather than vouched. Off the connect path;
/// never fails.
fn spawn_relist_if_vouched(
    lookup: Option<Arc<crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>>>,
    stored: Option<&crate::device_key::StoredDeviceKey>,
    did: &str,
) {
    let (Some(lookup), Some(stored)) = (lookup, stored) else {
        return;
    };
    if stored.record_uri.is_none() {
        return;
    }
    let kid = crate::sigtag::derive_kid(
        &ed25519_dalek::SigningKey::from_bytes(&stored.seed).verifying_key(),
    );
    let did = did.to_string();
    tokio::spawn(async move {
        if lookup.holds_origin_answer(&did, &kid).await {
            lookup.refresh_account(&did).await;
        }
    });
}

/// Right after a new sign-in, replace a stored key with a new one, saved with
/// no record URI so this connect publishes it, when the server refused it as
/// expired or retired, when it is past its lifetime by its own date, or when
/// the account's records retired it or let it expire. A saved login or a
/// reconnect reads and changes nothing. Records count only once their
/// repository proof checks, through `lookup`'s cache, and only the records
/// that can retire the key are proven.
async fn replace_retired_device_key<P: freeq_oauth::ClientProvider>(
    fresh_sign_in: bool,
    store: Option<&dyn crate::device_key::DeviceKeyStore>,
    lookup: &crate::key_lookup::KeyLookup<P>,
    did: &str,
) {
    let (true, Some(store)) = (fresh_sign_in, store) else {
        return;
    };
    let Ok(Some(stored)) = store.load(did) else {
        return;
    };
    // Refused by the server as expired or retired, or past its lifetime by
    // its own date: replaced without asking the account. The flag is what
    // makes a server with a shorter lifetime, or a clock ahead of this one,
    // still converge.
    if stored.refused || crate::device_key::past_key_lifetime(&stored.created_at) {
        save_replacement(store, did);
        return;
    }
    let kid = crate::sigtag::derive_kid(
        &ed25519_dalek::SigningKey::from_bytes(&stored.seed).verifying_key(),
    );
    let records = match lookup.proven_retirement_closure(did, &kid).await {
        Ok(records) => records,
        Err(e) => {
            tracing::warn!(error = %e, "device key records not read; keeping the stored key");
            return;
        }
    };
    let now = chrono::Utc::now();
    let retired = crate::identity_records::device_key_history(did, &records)
        .iter()
        .any(|k| k.kid == kid && k.retired_or_expired(now));
    if retired {
        save_replacement(store, did);
    }
}

/// Save a new key in place of the stored one, with no record URI, so this
/// connect presents and publishes it. A store that fails keeps the old key.
fn save_replacement(store: &dyn crate::device_key::DeviceKeyStore, did: &str) {
    let replacement = crate::device_key::StoredDeviceKey::generate();
    if let Err(e) = store.save(did, &replacement) {
        tracing::warn!(error = %e, "replacement device key not saved; keeping the old one");
    }
}

/// Save the stored device key marked refused, when it is the key this
/// connection presented (`presented`, its seed); a session key the client
/// fell back to leaves the store as it is. A store that fails leaves it as it
/// was.
fn mark_device_key_refused(
    store: Option<&dyn crate::device_key::DeviceKeyStore>,
    did: Option<&str>,
    presented: Option<[u8; 32]>,
) {
    let (Some(store), Some(did), Some(presented)) = (store, did, presented) else {
        return;
    };
    match store.load(did) {
        Ok(Some(stored)) if stored.seed == presented && !stored.refused => {
            let refused = crate::device_key::StoredDeviceKey {
                refused: true,
                ..stored
            };
            if let Err(e) = store.save(did, &refused) {
                tracing::warn!(error = %e, "the refused device key could not be marked");
            }
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "the refused device key could not be read"),
    }
}

/// The did:web of the peer server a relayed line's `+freeq.at/origin`
/// names, whose own key may have signed it; `None` without one, or for a
/// value that is not a host name.
fn origin_server_did(origin: Option<&str>) -> Option<String> {
    let origin = origin?;
    let host_name = !origin.is_empty()
        && origin
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    host_name.then(|| format!("did:web:{origin}"))
}

/// Checks received signatures for one connection. Holds the connected
/// server's own key set, so a signature the server made on a sender's behalf
/// reads as the server's.
struct SignatureChecker {
    lookup: Arc<crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>>,
    server_keys: parking_lot::Mutex<ServerKeySet>,
    /// One key-set fetch at a time.
    fetching: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct ServerKeySet {
    fetched: bool,
    /// The DID the set is published under.
    did: Option<String>,
    /// Each key, with when it stopped counting.
    keys: HashMap<String, crate::key_lookup::ListedKey>,
    /// Kids the set has been fetched again for, once each per session, and
    /// whether that read succeeded.
    refetched: HashMap<String, bool>,
}

impl SignatureChecker {
    fn new(lookup: Arc<crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>>) -> Self {
        Self {
            lookup,
            server_keys: parking_lot::Mutex::new(ServerKeySet::default()),
            fetching: tokio::sync::Mutex::new(()),
        }
    }

    /// The verdict a line is delivered with: final when nothing needs
    /// fetching, else `Pending`.
    fn at_delivery(&self, look: &crate::verdict::FirstLook) -> crate::verdict::Verdict {
        use crate::verdict::{FirstLook, VerdictState};
        match look {
            FirstLook::Unsigned => plain_verdict(VerdictState::Unsigned, None),
            FirstLook::Unverifiable(kid) => plain_verdict(VerdictState::Unverifiable, kid.clone()),
            FirstLook::Check(signed) => {
                let server_key = self.server_key(&signed.kid);
                match server_key {
                    Some(key) => self.own_key_verdict(signed, &key),
                    None => plain_verdict(VerdictState::Pending, Some(signed.kid.clone())),
                }
            }
        }
    }

    /// The verdict once the key is found, or found nowhere.
    async fn resolve(&self, signed: &crate::verdict::Signed) -> crate::verdict::Verdict {
        use crate::verdict::{KeyLayer, Verdict, VerdictState};
        self.fetch_server_keys(false).await;
        if let Some(key) = self.server_key(&signed.kid) {
            return self.own_key_verdict(signed, &key);
        }

        let at_ms = crate::sigtag::msgid_timestamp_ms(&signed.msgid)
            .and_then(|ms| i64::try_from(ms).ok())
            .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
        let at = chrono::DateTime::from_timestamp_millis(at_ms).unwrap_or_else(chrono::Utc::now);
        let lookup = |did: String, retry: bool, server: bool| {
            let lookup = self.lookup.clone();
            let kid = signed.kid.clone();
            async move {
                let ask = crate::key_lookup::KeyAsk { retry, server };
                lookup
                    .key_for_at_with(&did, &kid, at, ask)
                    .await
                    .ok()
                    .flatten()
            }
        };
        let found = match origin_server_did(signed.origin.as_deref()) {
            None => lookup(signed.did.clone(), true, false).await,
            Some(server) => {
                // Every relayed line carries its origin, whether the sender
                // or the peer server signed it. The sender is asked first
                // without the retry delays, so a line the server signed is
                // not held up by them.
                let missed_before = self.lookup.holds_miss(&signed.did, &signed.kid).await;
                match lookup(signed.did.clone(), false, false).await {
                    Some(found) => Some(found),
                    None => {
                        // The peer server's own key, which signs on a
                        // sender's behalf. The kid is a hash of the key, so
                        // neither a wrong key nor a forged tag can make a
                        // line verify here. No retries: the origin reads a
                        // server's document itself before it answers.
                        if let Some(by_server) = lookup(server, false, true).await {
                            return server_verdict(signed, &by_server.public_key);
                        }
                        // Not the server's: the sender's key, which the
                        // origin may still be fetching from the peer. Its
                        // miss from just now is dropped and it is asked again
                        // with the retries a line that just arrived gets; a
                        // miss remembered from an earlier line stands.
                        if missed_before {
                            None
                        } else {
                            self.lookup.forget_with(&signed.did, &signed.kid, false);
                            lookup(signed.did.clone(), true, false).await
                        }
                    }
                }
            }
        };
        if let Some(found) = found {
            let state = match crate::verdict::check(signed, &found.public_key) {
                Ok(false) => VerdictState::Invalid,
                Err(()) => VerdictState::Unverifiable,
                Ok(true)
                    if found
                        .retired_at
                        .is_some_and(|r| r.saturating_mul(1000) <= at_ms) =>
                {
                    VerdictState::Retired
                }
                Ok(true) => VerdictState::Device,
            };
            let layer = (state == VerdictState::Device).then_some(match found.source {
                crate::key_lookup::KeySource::IdentityRecord => KeyLayer::Published,
                crate::key_lookup::KeySource::DidKey => KeyLayer::DidKey,
                _ => KeyLayer::Vouched,
            });
            return Verdict {
                state,
                layer,
                kid: Some(signed.kid.clone()),
                key_source: Some(found.source),
            };
        }

        // A kid no source holds may be a key the server rotated to since its
        // set was read: read it again, once per kid.
        let first_time = {
            let mut set = self.server_keys.lock();
            !set.refetched.contains_key(&signed.kid)
                && set.refetched.insert(signed.kid.clone(), false).is_none()
        };
        if first_time {
            if self.fetch_server_keys(true).await {
                self.server_keys
                    .lock()
                    .refetched
                    .insert(signed.kid.clone(), true);
            }
            if let Some(key) = self.server_key(&signed.kid) {
                return self.own_key_verdict(signed, &key);
            }
        }
        plain_verdict(VerdictState::Unverifiable, Some(signed.kid.clone()))
    }

    /// The verdict on a signature made with one of the connected server's
    /// own keys. "Signed by the server" is a chat verdict, for a server
    /// signing a chat line on a sender's behalf: a task message counts only
    /// signed by the author it names with that author's own key, so a task
    /// document naming anyone but the server itself reads invalid under the
    /// server's key, whatever the check says. The server's own task
    /// documents keep the server verdict.
    fn own_key_verdict(
        &self,
        signed: &crate::verdict::Signed,
        key: &[u8; 32],
    ) -> crate::verdict::Verdict {
        use crate::verdict::{SignedDoc, VerdictState};
        if matches!(signed.doc, SignedDoc::Act { .. }) && !self.is_server(&signed.did) {
            return plain_verdict(VerdictState::Invalid, Some(signed.kid.clone()));
        }
        server_verdict(signed, key)
    }

    fn server_key(&self, kid: &str) -> Option<[u8; 32]> {
        self.server_keys.lock().keys.get(kid).map(|(key, _)| *key)
    }

    /// What the connected server's own key set says about `kid`, for a
    /// ruling made under the server's own name `home`: as a referee's own
    /// site answers (`KeyLookup::own_host_answer`). A kid the set lacks reads
    /// it once more, once per kid, counted only when that read succeeds; a
    /// read that fails cannot answer, and the next ruling under the kid
    /// reads again. A set published under another name is not the
    /// referee's list: `None`, and the referee's own site is asked.
    async fn server_ruling_key(
        &self,
        home: &str,
        kid: &str,
    ) -> Option<crate::key_lookup::OwnHostAnswer> {
        use crate::key_lookup::OwnHostAnswer;
        self.fetch_server_keys(false).await;
        if !self.answered_for(kid) {
            let _one_at_a_time = self.fetching.lock().await;
            // A read that finished while this ask waited may have answered it.
            if !self.answered_for(kid) {
                if !self.read_server_keys().await {
                    return Some(OwnHostAnswer::CannotAnswer);
                }
                self.server_keys
                    .lock()
                    .refetched
                    .insert(kid.to_string(), true);
            }
        }
        // Read with the set's lock released before the name is compared,
        // which takes it again.
        let found = self.server_key_dated(kid);
        match (found, self.is_server(home)) {
            (Some((public_key, retired_at)), true) => Some(OwnHostAnswer::Listed {
                public_key,
                retired_at,
            }),
            (None, true) => Some(OwnHostAnswer::NotListed),
            (_, false) => None,
        }
    }

    /// Whether the held set answers for `kid`: it holds the key, or a read
    /// made for this kid succeeded.
    fn answered_for(&self, kid: &str) -> bool {
        let set = self.server_keys.lock();
        set.keys.contains_key(kid) || set.refetched.get(kid) == Some(&true)
    }

    /// The connected server's own key under `kid`, with when it stopped
    /// counting.
    fn server_key_dated(&self, kid: &str) -> Option<crate::key_lookup::ListedKey> {
        self.server_keys.lock().keys.get(kid).copied()
    }

    /// Whether `did` is the name the connected server publishes its keys
    /// under.
    fn is_server(&self, did: &str) -> bool {
        self.server_keys.lock().did.as_deref() == Some(did)
    }

    /// Read the server's key set: `/api/v1/signing-key` names the DID it is
    /// published under, `/api/v1/signing-keys/{did}` lists every key, current
    /// and retired. Once, unless `again`. Whether the set was read.
    async fn fetch_server_keys(&self, again: bool) -> bool {
        let _one_at_a_time = self.fetching.lock().await;
        if self.server_keys.lock().fetched && !again {
            return true;
        }
        self.read_server_keys().await
    }

    /// One read of the server's key set, for a caller holding `fetching`.
    async fn read_server_keys(&self) -> bool {
        let read = match self.lookup.origin_base() {
            Some(origin) => fetch_server_key_set(&self.lookup, origin).await,
            None => None,
        };
        let mut set = self.server_keys.lock();
        set.fetched = true;
        match read {
            Some((did, keys)) => {
                set.did = Some(did);
                set.keys.extend(keys);
                true
            }
            None => false,
        }
    }
}

fn plain_verdict(
    state: crate::verdict::VerdictState,
    kid: Option<String>,
) -> crate::verdict::Verdict {
    crate::verdict::Verdict {
        state,
        layer: None,
        kid,
        key_source: None,
    }
}

/// A signature whose kid is one of the server's own keys.
fn server_verdict(signed: &crate::verdict::Signed, key: &[u8; 32]) -> crate::verdict::Verdict {
    use crate::verdict::VerdictState;
    let state = match crate::verdict::check(signed, key) {
        Ok(true) => VerdictState::Server,
        Ok(false) => VerdictState::Invalid,
        Err(()) => VerdictState::Unverifiable,
    };
    plain_verdict(state, Some(signed.kid.clone()))
}

/// The DID the server publishes its key set under, and every key in the
/// set by kid, with when each stopped counting. `None` when the server
/// names no usable DID or publishes no set.
async fn fetch_server_key_set(
    lookup: &crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>,
    origin: &str,
) -> Option<(String, HashMap<String, crate::key_lookup::ListedKey>)> {
    use freeq_oauth::ClientProvider;
    let origin = origin.trim_end_matches('/');
    let get = |url: String| async move {
        let client = lookup.reader.clients.client_for(&url).await.ok()?;
        let resp = client
            .get(&url)
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<serde_json::Value>().await.ok()
    };
    let did = get(format!("{origin}/api/v1/signing-key"))
        .await
        .as_ref()
        .and_then(server_did_from_signing_key)?;
    let set = get(format!("{origin}/api/v1/signing-keys/{did}")).await?;
    Some((did, crate::key_lookup::key_list(&set)?))
}

/// The DID a server publishes its key set under, from its
/// `/api/v1/signing-key` answer. Only a did:web made of characters a DID may
/// hold, since it becomes part of a URL.
fn server_did_from_signing_key(body: &serde_json::Value) -> Option<String> {
    let did = body.get("did")?.as_str()?;
    let name = did.strip_prefix("did:web:")?;
    let usable = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '%'));
    usable.then(|| did.to_string())
}

/// Look at a received line's signature, for the verdict it is delivered
/// with. When that verdict is `Pending`, the check still to run comes back
/// too; the caller starts it once the line has gone out.
fn verdict_at_delivery(
    checker: Option<&Arc<SignatureChecker>>,
    maps: &DidMaps,
    tags: &HashMap<String, String>,
    target: &str,
    body: Option<&str>,
) -> (
    Option<crate::verdict::Verdict>,
    Option<crate::verdict::Signed>,
) {
    let Some(checker) = checker else {
        return (None, None);
    };
    let look = first_look_at(maps, tags, target, body);
    let verdict = checker.at_delivery(&look);
    let follow_up = match look {
        crate::verdict::FirstLook::Check(signed)
            if verdict.state == crate::verdict::VerdictState::Pending =>
        {
            Some(signed)
        }
        _ => None,
    };
    (Some(verdict), follow_up)
}

/// What a received line's signature covers, as far as can be said before
/// any key is fetched.
fn first_look_at(
    maps: &DidMaps,
    tags: &HashMap<String, String>,
    target: &str,
    body: Option<&str>,
) -> crate::verdict::FirstLook {
    let maps = maps.lock();
    let target_did = maps.nick_to_did.get(&target.to_lowercase()).cloned();
    crate::verdict::first_look(&crate::verdict::Line {
        tags,
        target,
        body,
        own_did: maps.own_did.as_deref(),
        target_did: target_did.as_deref(),
    })
}

/// Whether a delivered verdict is a signature from the sender's device.
fn is_device(verdict: &Option<crate::verdict::Verdict>) -> bool {
    verdict
        .as_ref()
        .is_some_and(|v| v.state == crate::verdict::VerdictState::Device)
}

/// A signed line inside an open batch whose check waits for the batch to
/// close, so every signer the batch names is looked up in one request.
struct HeldCheck {
    signed: crate::verdict::Signed,
    taught: Option<(String, String)>,
    act: Option<ActHooks>,
}

/// What a task event waiting in its connection's [`ActLine`] needs from its
/// line's check: a ruling's final verdict, and to have gone up before that
/// verdict is sent, so an app never has a pending verdict replace the
/// final one.
struct ActHooks {
    settled: Option<tokio::sync::oneshot::Sender<crate::verdict::Verdict>>,
    /// Fires, or is dropped, once the event has gone up or been dropped.
    up: tokio::sync::oneshot::Receiver<()>,
}

/// One open batch's held checks, the rulings read inside it, each told
/// when it closes, and its other task events, which go up at its close;
/// rulings and events dropped unsent when the connection ends with it open.
#[derive(Default)]
struct HeldBatch {
    checks: Vec<HeldCheck>,
    rulings: Vec<tokio::sync::oneshot::Sender<()>>,
    /// Each an `Event::Act`, in wire order.
    acts: Vec<Event>,
}

/// Open batches other than `draft/multiline`, by batch id, with the checks
/// held on each. A replayed batch can carry hundreds of lines by a handful of
/// signers; holding the checks until it closes turns one lookup per line into
/// one batch request for the lot. As the JS client does (`checkLater` and
/// `startDeferredChecks`).
type DeferredBatches = HashMap<String, HeldBatch>;

/// The open batches and the checks they hold, with what it takes to start
/// them. Dropped when the read loop ends, however it ends — a `break`, an
/// error returned through `?`, or the task itself being dropped — and every
/// held check is started then. Without this a connection that ended with a
/// batch still open dropped its held checks, and a client that persists the
/// settled verdict kept those lines pending for good.
struct HeldChecksOnExit {
    batches: DeferredBatches,
    checker: Option<Arc<SignatureChecker>>,
    maps: DidMaps,
    event_tx: mpsc::Sender<Event>,
    /// The connection's task events still in line, ended here too.
    acts: Option<Arc<ActLine>>,
}

impl Drop for HeldChecksOnExit {
    fn drop(&mut self) {
        start_every_held_check(
            &mut self.batches,
            self.checker.as_ref(),
            &self.maps,
            &self.event_tx,
        );
        if let Some(acts) = &self.acts {
            acts.end();
        }
    }
}

/// Start the checks every open batch holds, and leave the batches empty.
fn start_every_held_check(
    batches: &mut DeferredBatches,
    checker: Option<&Arc<SignatureChecker>>,
    maps: &DidMaps,
    event_tx: &mpsc::Sender<Event>,
) {
    // A ruling read inside a batch the connection's end cut off is dropped
    // with it: its sender goes unsent. So are its held task events, for the
    // replay to bring back.
    for (_, held) in batches.drain() {
        start_deferred_checks(held.checks, checker, maps, event_tx);
    }
}

/// Start a pending check, or hold it on the open batch the line names.
fn check_now_or_hold(
    batches: &mut DeferredBatches,
    batch_id: Option<&String>,
    checker: Option<&Arc<SignatureChecker>>,
    signed: Option<crate::verdict::Signed>,
    taught: Option<(String, String)>,
    act: Option<ActHooks>,
    maps: &DidMaps,
    event_tx: &mpsc::Sender<Event>,
) {
    if let (Some(_), Some(signed)) = (checker, &signed)
        && let Some(id) = batch_id
        && let Some(held) = batches.get_mut(id)
    {
        held.checks.push(HeldCheck {
            signed: signed.clone(),
            taught,
            act,
        });
        return;
    }
    spawn_verdict_check(checker, signed, taught, act, maps, event_tx);
}

/// Start the checks held on a closed batch, once its signers' records are
/// prefetched in one request (see `KeyLookup::prefetch`), then the keys the
/// records did not answer in one more (`KeyLookup::prefetch_keys`). A
/// relayed line's key is asked under its peer server too, where the line's
/// check looks for it next. Off the receive path.
fn start_deferred_checks(
    held: Vec<HeldCheck>,
    checker: Option<&Arc<SignatureChecker>>,
    maps: &DidMaps,
    event_tx: &mpsc::Sender<Event>,
) {
    let Some(checker) = checker else { return };
    if held.is_empty() {
        return;
    }
    let checker = checker.clone();
    let maps = maps.clone();
    let event_tx = event_tx.clone();
    tokio::spawn(async move {
        let mut dids: Vec<String> = Vec::new();
        let mut pairs: Vec<crate::key_lookup::KeyPair> = Vec::new();
        for check in &held {
            let signed = &check.signed;
            // A did:key signer's key is read from its DID: nothing to ask.
            if !crate::address::is_did(&signed.did)
                || crate::key_lookup::did_key_answer(&signed.did, &signed.kid).is_some()
            {
                continue;
            }
            if !dids.contains(&signed.did) {
                dids.push(signed.did.clone());
            }
            // A relayed line's key is asked under its peer server too,
            // where the line's check looks for it next.
            let server = origin_server_did(signed.origin.as_deref())
                .map(|server| crate::key_lookup::KeyPair::server(server, &signed.kid));
            for pair in std::iter::once(crate::key_lookup::KeyPair::new(&signed.did, &signed.kid))
                .chain(server)
            {
                if !pairs.contains(&pair) {
                    pairs.push(pair);
                }
            }
        }
        checker.lookup.prefetch(&dids).await;
        checker.lookup.prefetch_keys(&pairs).await;
        for check in held {
            spawn_verdict_check(
                Some(&checker),
                Some(check.signed),
                check.taught,
                check.act,
                &maps,
                &event_tx,
            );
        }
    });
}

/// Finish a pending check off the receive path and send its verdict.
///
/// `taught` is the (nick, DID) pairing the line's account tag taught; a
/// device verdict for that DID makes the pairing a verified one. A task
/// event waiting in line (`act`) is told the verdict, and the verdict is
/// sent once the event has gone up.
fn spawn_verdict_check(
    checker: Option<&Arc<SignatureChecker>>,
    signed: Option<crate::verdict::Signed>,
    taught: Option<(String, String)>,
    act: Option<ActHooks>,
    maps: &DidMaps,
    event_tx: &mpsc::Sender<Event>,
) {
    let (Some(checker), Some(signed)) = (checker, signed) else {
        return;
    };
    let checker = checker.clone();
    let maps = maps.clone();
    let event_tx = event_tx.clone();
    tokio::spawn(async move {
        let verdict = checker.resolve(&signed).await;
        // Learned before the verdict goes out, so a consumer that has the
        // verdict can rely on the pairing.
        if verdict.state == crate::verdict::VerdictState::Device
            && let Some((nick, did)) = taught
            && did == signed.did
            && maps.lock().learn(&nick, &did, true)
        {
            let _ = event_tx.send(Event::MemberDid { nick, did }).await;
        }
        if let Some(act) = act {
            if let Some(settled) = act.settled {
                let _ = settled.send(verdict.clone());
            }
            let _ = act.up.await;
        }
        let _ = event_tx
            .send(Event::Verdict {
                msgid: signed.msgid,
                verdict,
            })
            .await;
    });
}

/// Publish a stored device key through the app's `Enrollment`, off the
/// connect path. A published key is saved with its record's URI, and the
/// account is re-listed so this client's own lines see the new record; one
/// that needs a new sign-in is reported; a failure is tried again next
/// connect.
fn spawn_enrollment(
    store: Arc<dyn crate::device_key::DeviceKeyStore>,
    enrollment: Arc<dyn crate::device_key::Enrollment>,
    stored: crate::device_key::StoredDeviceKey,
    key: ed25519_dalek::SigningKey,
    did: String,
    label: Option<String>,
    event_tx: mpsc::Sender<Event>,
    key_lookup: Option<Arc<crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>>>,
    self_tx: mpsc::WeakSender<Command>,
) {
    use crate::device_key::EnrollOutcome;
    // A key past its lifetime would be refused as soon as it is published.
    if crate::device_key::past_key_lifetime(&stored.created_at) {
        tracing::warn!("device key past its lifetime; not published");
        return;
    }
    tokio::spawn(async move {
        let pubkey_b64 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes());
        let key = crate::crypto::PrivateKey::Ed25519(key);
        let record = match crate::identity_records::build_device_record(
            &key,
            &did,
            &stored.created_at,
            label.as_deref(),
        ) {
            Ok(record) => record,
            Err(e) => {
                tracing::warn!(error = %e, "device key record not built");
                return;
            }
        };
        match enrollment.publish(record, key.public_key_multibase()).await {
            EnrollOutcome::Published { uri } => {
                // Read again: a refusal may have marked the key meanwhile,
                // and a key replaced meanwhile must not take this key's URI,
                // or it would read as published.
                match store.load(&did) {
                    Ok(Some(current)) if current.seed == stored.seed => {
                        let published = crate::device_key::StoredDeviceKey {
                            record_uri: Some(uri),
                            ..current
                        };
                        if let Err(e) = store.save(&did, &published) {
                            tracing::warn!(error = %e, "published device key not saved");
                        }
                    }
                    Ok(_) => tracing::warn!("device key replaced while it was published"),
                    Err(e) => tracing::warn!(error = %e, "published device key not read back"),
                }
                // The key again, so the server reads the account as it does
                // at every connect and its copy, which readers are served,
                // holds this record. The queue is this connection's: once it
                // has ended, nothing is sent.
                if let Some(tx) = self_tx.upgrade() {
                    let _ = tx.send(Command::Raw(format!("MSGSIG {pubkey_b64}"))).await;
                }
                // The listing taken at connect predates this record, and so
                // may the home server's copy. Our own lines are checked
                // against it, so the account is listed at the PDS now.
                if let Some(lookup) = key_lookup {
                    lookup.refresh_account(&did).await;
                }
            }
            EnrollOutcome::NeedsSignIn => {
                let _ = event_tx.send(Event::SigningKeyUnpublished).await;
            }
            EnrollOutcome::Failed(reason) => {
                tracing::warn!(%reason, "device key not published; tried again next connect");
            }
        }
    });
}

async fn run_irc<R, W>(
    mut reader: R,
    mut writer: W,
    config: &ConnectConfig,
    signer: Option<Arc<dyn ChallengeSigner>>,
    event_tx: mpsc::Sender<Event>,
    mut cmd_rx: mpsc::Receiver<Command>,
    self_tx: mpsc::WeakSender<Command>,
    echo_registry: EchoRegistry,
    caps_acked: CapsAcked,
    did_maps: DidMaps,
) -> Result<()>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    // Always negotiate capabilities (message-tags, and optionally sasl)
    writer.write_all(b"CAP LS 302\r\n").await?;

    writer
        .write_all(format!("NICK {}\r\n", config.nick).as_bytes())
        .await?;
    writer
        .write_all(format!("USER {} 0 * :{}\r\n", config.user, config.realname).as_bytes())
        .await?;

    let mut sasl_in_progress = false;
    let mut registered = false;
    // Our own confirmed nick (001, self-NICK) — needed to tell which end of
    // a DM is the peer when computing dm_key.
    let mut own_nick = String::new();
    // The name the server put in the source of this connection's welcome:
    // the name it signs under as `did:web:<name>`, and the referee every task
    // opened here names (`name_home`). This loop is one connection, so a new
    // one starts without it.
    let mut server_name: Option<String> = None;
    let mut nick_tries: u32 = 0;
    let mut web_token = config.web_token.clone();
    let mut authenticated_did: Option<String> = None;
    let mut pending_commands: Vec<Command> = Vec::new();
    // Task event ids already handed up. The same event arrives up to three
    // times — our own echo, the replay a channel hands a joiner, and the
    // history that joiner asks for next — and only the first is an event.
    // Shared with the task-event line, which records what it sends up; a
    // ruling that fails its check never goes up, so is never recorded.
    let seen_act_events: Arc<parking_lot::Mutex<SeenActEvents>> = Default::default();
    // Session message-signing keypair (generated after SASL success)
    let mut msg_signing_key: Option<ed25519_dalek::SigningKey> = None;
    // The seed of the stored device key this connection presented; `None`
    // when it signs with a session key.
    let mut presented_seed: Option<[u8; 32]> = None;
    let mut msg_signing_did: Option<String> = None;
    // The session signing key's public half, waiting for registration to
    // finish so `MSGSIG` isn't sent into a connection that will discard it.
    let mut pending_msgsig: Option<String> = None;
    // A stored device key the account does not have yet, published once
    // `MSGSIG` has gone out.
    let mut pending_enrollment: Option<crate::device_key::StoredDeviceKey> = None;
    // Signature checks on received lines, when the app asked for them.
    let checker: Option<Arc<SignatureChecker>> = config.key_lookup.clone().map(|lookup| {
        if lookup.origin_base().is_none() {
            lookup.set_default_origin_base(server_http_origin(&config.server_addr));
        }
        Arc::new(SignatureChecker::new(lookup))
    });
    // Open `draft/multiline` batches keyed by batch id. Chunks
    // accumulate here while the batch is open; the BATCH closer drains
    // and emits a single Event::Message with the assembled body.
    // Checks held on open batches other than `draft/multiline`, by batch id.
    // The guard starts whatever is still held when this loop ends.
    // Rulings, and the task events behind them, wait here before going up.
    let acts = ActLine::new(
        event_tx.clone(),
        checker.clone(),
        did_maps.clone(),
        seen_act_events.clone(),
    );
    let mut deferred = HeldChecksOnExit {
        batches: std::collections::HashMap::new(),
        checker: checker.clone(),
        maps: did_maps.clone(),
        event_tx: event_tx.clone(),
        acts: Some(acts.clone()),
    };
    let mut multiline_batches: std::collections::HashMap<String, InboundMultilineBatch> =
        std::collections::HashMap::new();
    let mut line_buf = String::new();
    // The task event awaiting the server's answer, and the sends queued behind
    // it. One at a time: a refusal names no event id, so the only thing that
    // makes a `FAIL TAGMSG` attributable is there being exactly one send it
    // could belong to.
    let mut awaiting_act: Option<AwaitingAct> = None;
    let mut act_queue: std::collections::VecDeque<Command> = std::collections::VecDeque::new();
    let mut last_activity = tokio::time::Instant::now();
    let ping_interval = tokio::time::Duration::from_secs(60);
    let ping_timeout = tokio::time::Duration::from_secs(120);
    // Paced separately from `last_activity`: re-arming the timer off
    // `last_activity` alone busy-loops once the first keepalive fires
    // (the deadline stays in the past until inbound data arrives),
    // spamming PINGs for a full RTT — or for 60s into a dead socket.
    let mut next_ping = last_activity + ping_interval;

    loop {
        tokio::select! {
            result = reader.read_line(&mut line_buf) => {
                let n = result?;
                if n == 0 {
                    let _ = event_tx.send(Event::Disconnected { reason: "EOF".to_string() }).await;
                    break;
                }

                last_activity = tokio::time::Instant::now();
                next_ping = last_activity + ping_interval;
                let raw = line_buf.trim_end().to_string();
                let _ = event_tx.send(Event::RawLine(raw.clone())).await;

                if let Some(msg) = Message::parse(&line_buf) {
                    // Does this line answer a task event whose line is held?
                    // The echo of the event itself says the server took it; a
                    // `FAIL TAGMSG` says it did not. Read before the ordinary
                    // handling below, which still sees the line as it always
                    // did.
                    if let Some(held) = awaiting_act.as_ref() {
                        let accepted = msg.command == "TAGMSG"
                            && msg.tags.get(crate::chatsig::EVENT_ID_TAG)
                                == Some(&held.event_id);
                        let refused = msg.command == "FAIL"
                            && msg.params.first().map(String::as_str) == Some("TAGMSG");
                        if accepted || refused {
                            let held = awaiting_act.take().expect("checked");
                            let verdict = if accepted {
                                Ok(())
                            } else {
                                Err(anyhow::anyhow!("{}", msg.params[1..].join(" ")))
                            };
                            let verifies = caps_acked.lock().acked.contains(MSGSIG_CAP);
                            finish_act(&mut writer, held, verdict, &msg_signing_key, &msg_signing_did, verifies).await?;
                            awaiting_act = next_act(
                                &mut writer, &mut act_queue, &msg_signing_key, &msg_signing_did, verifies,
                            )
                            .await?;
                        }
                    }
                    match msg.command.as_str() {
                        // ERR_NICKNAMEINUSE
                        "433" => {
                            // Nickname is already in use; try a variant before registration completes.
                            // Use base nick from config and append a short suffix.
                            nick_tries = nick_tries.saturating_add(1);
                            if nick_tries <= 5 {
                                let base = &config.nick;
                                let alt = if nick_tries == 1 {
                                    format!("{}1", base)
                                } else {
                                    format!("{}{}", base, nick_tries)
                                };
                                // Best-effort: attempt new nick immediately.
                                writer.write_all(format!("NICK {}\r\n", alt).as_bytes()).await?;
                            } else {
                                // Give up; let reconnect logic handle it.
                                let _ = event_tx.send(Event::Disconnected { reason: "Nick in use".to_string() }).await;
                                break;
                            }
                        }
                        "CAP" => {
                            handle_cap_response(&msg, &signer, &web_token, &mut writer, &mut sasl_in_progress, &caps_acked).await?;
                        }
                        "AUTHENTICATE" => {
                            if let Some(ref token) = web_token {
                                // Web-token SASL: server sends challenge, we respond with JSON
                                // containing method:"web-token" and the token as signature.
                                // The DID is extracted by the server from the token lookup.
                                let payload = msg.params.first().map(|s| s.as_str()).unwrap_or("");
                                if payload == "+" || !payload.is_empty() {
                                    // For web-token, we need the DID from the token lookup.
                                    // Send a JSON response matching ChallengeResponse format.
                                    // The DID comes from the server's token store, but we need
                                    // to send *something* — use a placeholder that matches.
                                    // Actually, we need the DID. Extract from config or just
                                    // send with empty DID — server validates via token lookup.
                                    let response = serde_json::json!({
                                        "did": "", // Server fills from token lookup
                                        "method": "web-token",
                                        "signature": token,
                                    });
                                    use base64::Engine;
                                    let json_bytes = response.to_string();
                                    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json_bytes.as_bytes());
                                    write_sasl_response(&mut writer, Ok(encoded)).await?;
                                }
                            } else if let Some(ref signer) = signer {
                                handle_authenticate_challenge(&msg, signer.as_ref(), config.owner_did.as_deref(), &mut writer).await?;
                            }
                        }
                        // Handle DPOP_NONCE notice during SASL — update signer nonce
                        "NOTICE" if sasl_in_progress => {
                            if let Some(text) = msg.params.last()
                                && let Some(nonce) = text.strip_prefix("DPOP_NONCE ")
                                    && let Some(ref s) = signer {
                                        s.set_dpop_nonce(nonce.trim());
                                    }
                                    // Server will re-issue AUTHENTICATE challenge next
                        }
                        // 900 RPL_LOGGEDIN — server tells us our authenticated DID
                        "900" => {
                            // :server 900 nick :You are now logged in as did:plc:...
                            if let Some(text) = msg.params.last()
                                && let Some(did) = text.split("as ").last() {
                                    let did = did.trim().to_string();
                                    if did.starts_with("did:") {
                                        authenticated_did = Some(did);
                                    }
                                }
                        }
                        "903" => {
                            sasl_in_progress = false;
                            let did = authenticated_did.take()
                                .or_else(|| signer.as_ref().map(|s| s.did().to_string()))
                                .unwrap_or_default();
                            if !did.is_empty() {
                                did_maps.lock().set_own_did(&did);
                            }
                            // Only where the key can be used: a server that
                            // never negotiated the cap cannot verify a client
                            // document, so registering a key with it files a
                            // public key it will never read — and the command
                            // itself is one an older server has no reason to
                            // know. Cap negotiation is settled by now.
                            let server_verifies_documents =
                                caps_acked.lock().acked.contains(MSGSIG_CAP);
                            if !did.is_empty() {
                                let _ = event_tx.send(Event::Authenticated { did: did.clone() }).await;
                            }
                            if !did.is_empty() && server_verifies_documents {
                                // Bounded: a slow account provider must not
                                // hold up registration.
                                if config.fresh_sign_in {
                                    // The configured key lookup, so its cache of
                                    // proven records serves both.
                                    let default_lookup;
                                    let lookup = match config.key_lookup.as_deref() {
                                        Some(lookup) => lookup,
                                        None => {
                                            default_lookup = crate::key_lookup::KeyLookup::new(
                                                crate::identity_records::RecordReader::new(
                                                    crate::did::DidResolver::http(),
                                                    freeq_oauth::SharedClient(
                                                        reqwest::Client::new(),
                                                    ),
                                                ),
                                                None,
                                                std::time::Duration::from_secs(3600),
                                            );
                                            &default_lookup
                                        }
                                    };
                                    if tokio::time::timeout(
                                        std::time::Duration::from_secs(60),
                                        replace_retired_device_key(
                                            true,
                                            config.device_key_store.as_deref(),
                                            lookup,
                                            &did,
                                        ),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        tracing::warn!(
                                            "the account read outlasted sixty seconds; keeping the stored key"
                                        );
                                    }
                                }
                                let (key, stored) =
                                    session_signing_key(config.device_key_store.as_deref(), &did);
                                presented_seed = stored.as_ref().map(|s| s.seed);
                                if config.enrollment.is_some() {
                                    pending_enrollment =
                                        stored.clone().filter(|s| s.record_uri.is_none());
                                }
                                spawn_relist_if_vouched(
                                    config.key_lookup.clone(),
                                    stored.as_ref(),
                                    &did,
                                );
                                let pubkey_bytes = key.verifying_key().as_bytes().to_vec();
                                use base64::Engine;
                                let pubkey_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pubkey_bytes);
                                msg_signing_key = Some(key);
                                msg_signing_did = Some(did);
                                // Registered on 001, not here: MSGSIG before
                                // registration completes is dropped by the
                                // server (`if !conn.registered { continue }`),
                                // which left the key unregistered and every
                                // "client-signed" message silently
                                // server-signed instead.
                                pending_msgsig = Some(pubkey_b64);
                            }
                            web_token = None;
                            writer.write_all(b"CAP END\r\n").await?;
                        }
                        "904" => {
                            // Reached only with no FAIL before it on this
                            // socket (the FAIL arm ends the loop): a server
                            // that sends none. This client asked to sign in,
                            // so it ends the connection rather than finish
                            // registering as a guest, and does not come back.
                            let reason = msg.params.get(1).cloned().unwrap_or_else(|| "Unknown".to_string());
                            let _ = event_tx.send(Event::AuthFailed { reason: reason.clone() }).await;
                            let _ = event_tx.send(Event::Disconnected { reason }).await;
                            break;
                        }
                        "BATCH" => {
                            if let Some(ref_id) = msg.params.first() {
                                if let Some(id) = ref_id.strip_prefix('+') {
                                    let batch_type = msg.params.get(1).cloned().unwrap_or_default();
                                    let target = msg.params.get(2).cloned().unwrap_or_default();
                                    if batch_type == "draft/multiline" {
                                        // Capture opener metadata so the
                                        // assembled message inherits the
                                        // right identity (msgid, time,
                                        // sender, client-only tags).
                                        let from = msg
                                            .prefix
                                            .as_deref()
                                            .and_then(|p| p.split('!').next())
                                            .unwrap_or("")
                                            .to_string();
                                        let mut opener_tags = msg.tags.clone();
                                        // The `batch` tag on the opener
                                        // is the PARENT batch (nesting).
                                        let parent_batch_id =
                                            opener_tags.remove("batch");
                                        multiline_batches.insert(
                                            id.to_string(),
                                            InboundMultilineBatch {
                                                target: target.clone(),
                                                from,
                                                opener_tags,
                                                lines: Vec::new(),
                                                parent_batch_id,
                                            },
                                        );
                                        // Suppress BatchStart for multiline
                                        // — the consumer gets a single
                                        // Message at close time instead.
                                    } else {
                                        // A replayed batch's signed lines are
                                        // checked together when it closes.
                                        deferred.batches
                                            .entry(id.to_string())
                                            .or_default();
                                        let _ = event_tx.send(Event::BatchStart {
                                            id: id.to_string(),
                                            batch_type,
                                            target,
                                        }).await;
                                    }
                                } else if let Some(id) = ref_id.strip_prefix('-') {
                                    if let Some(batch) = multiline_batches.remove(id) {
                                        let dm_key = dm_key_for(
                                            &did_maps,
                                            &own_nick,
                                            &batch.from,
                                            &batch.target,
                                        );
                                        let taught = batch
                                            .opener_tags
                                            .get("account")
                                            .filter(|did| {
                                                !batch.from.eq_ignore_ascii_case(&own_nick)
                                                    && crate::address::is_did(did)
                                            })
                                            .map(|did| (batch.from.clone(), did.clone()));
                                        dispatch_assembled_multiline(
                                            &event_tx,
                                            batch,
                                            dm_key,
                                            checker.as_ref(),
                                            &did_maps,
                                            taught,
                                            &mut deferred.batches,
                                        )
                                        .await;
                                    } else {
                                        if let Some(held) = deferred.batches.remove(id) {
                                            // Its task events, in wire order, then
                                            // its rulings, as the web does. A copy of
                                            // one already up is left out.
                                            for act in held.acts {
                                                if let Event::Act { event_id, .. } = &act
                                                    && seen_act_events.lock().first_sighting(event_id)
                                                {
                                                    let _ = event_tx.send(act).await;
                                                }
                                            }
                                            for ruling in held.rulings {
                                                let _ = ruling.send(());
                                            }
                                            start_deferred_checks(
                                                held.checks,
                                                checker.as_ref(),
                                                &did_maps,
                                                &event_tx,
                                            );
                                        }
                                        let _ = event_tx.send(Event::BatchEnd { id: id.to_string() }).await;
                                    }
                                }
                            }
                        }
                        "001" => {
                            let nick = msg.params.first().cloned().unwrap_or_default();
                            own_nick = nick.clone();
                            server_name = msg.prefix.clone().filter(|name| !name.is_empty());
                            let _ = event_tx.send(Event::Registered { nick }).await;
                            registered = true;
                            // Register the session's message-signing key now
                            // that the server will accept it — before any
                            // queued message goes out, so nothing is sent
                            // with a signature the server can't yet check.
                            if let Some(pubkey_b64) = pending_msgsig.take() {
                                writer
                                    .write_all(format!("MSGSIG {pubkey_b64}\r\n").as_bytes())
                                    .await?;
                                if let Some(stored) = pending_enrollment.take()
                                    && let (Some(store), Some(enrollment)) =
                                        (config.device_key_store.clone(), config.enrollment.clone())
                                    && let (Some(key), Some(did)) =
                                        (msg_signing_key.clone(), msg_signing_did.clone())
                                {
                                    spawn_enrollment(
                                        store,
                                        enrollment,
                                        stored,
                                        key,
                                        did,
                                        config.device_label.clone(),
                                        event_tx.clone(),
                                        config.key_lookup.clone(),
                                        self_tx.clone(),
                                    );
                                }
                            }
                            // Flush any commands that were queued before registration
                            let verifies = caps_acked.lock().acked.contains(MSGSIG_CAP);
                            for mut cmd in pending_commands.drain(..) {
                                name_home(&mut cmd, server_name.as_deref());
                                // A task event held back before registration
                                // waits like any other: it queues here and the
                                // line follows the server's answer.
                                if defers_companion(&cmd, &caps_acked) {
                                    act_queue.push_back(cmd);
                                } else {
                                    execute_command(&mut writer, cmd, &msg_signing_key, &msg_signing_did, verifies).await?;
                                }
                            }
                            if awaiting_act.is_none() {
                                awaiting_act = next_act(
                                    &mut writer, &mut act_queue, &msg_signing_key, &msg_signing_did, verifies,
                                )
                                .await?;
                            }
                        }
                        "353" => {
                            if msg.params.len() >= 4 {
                                let channel = msg.params[2].clone();
                                let nicks: Vec<String> = msg.params[3].split_whitespace().map(|s| s.to_string()).collect();
                                let _ = event_tx.send(Event::Names { channel, nicks }).await;
                            }
                        }
                        "366" => {
                            // RPL_ENDOFNAMES
                            if msg.params.len() >= 2 {
                                let channel = msg.params[1].clone();
                                let _ = event_tx.send(Event::NamesEnd { channel }).await;
                            }
                        }
                        // Vendor numeric: actor classes for members already in
                        // the channel, sent right after 366. Without it a client
                        // that joins a room an agent is already in renders that
                        // agent as a person — NAMES has no room for the class,
                        // and extended-join only reached clients already there.
                        "674" => {
                            if msg.params.len() >= 3 {
                                let channel = msg.params[1].clone();
                                let classes = crate::event::parse_actor_classes(&msg.params[2]);
                                if !classes.is_empty() {
                                    let _ = event_tx
                                        .send(Event::ActorClasses { channel, classes })
                                        .await;
                                }
                            }
                        }
                        "PING" => {
                            let token = msg.params.first().map(|s| s.as_str()).unwrap_or("");
                            writer.write_all(format!("PONG :{token}\r\n").as_bytes()).await?;
                        }
                        "JOIN" => {
                            let channel = msg.params.first().cloned().unwrap_or_default();
                            let nick = msg.prefix.as_deref()
                                .and_then(|p| p.split('!').next())
                                .unwrap_or("")
                                .to_string();
                            // extended-join: `JOIN <chan> <account> :<realname>`.
                            // account is "*" when the joiner isn't authenticated.
                            let account = msg.params.get(1)
                                .filter(|a| !a.is_empty() && a.as_str() != "*")
                                .cloned();
                            if let Some(did) = account.as_deref()
                                && crate::address::is_did(did)
                                && did_maps.lock().learn(&nick, did, false)
                            {
                                let _ = event_tx
                                    .send(Event::MemberDid { nick: nick.clone(), did: did.to_string() })
                                    .await;
                            }
                            // A joiner's class rides the JOIN as a tag. Passed on
                            // as an ActorClasses event, after the Joined, so a
                            // client already in the room badges an agent that
                            // joins after it (674 only covers those there first).
                            let class = msg.tags.get("+freeq.at/actor-class")
                                .or_else(|| msg.tags.get("freeq.at/actor-class"))
                                .filter(|c| c.as_str() == "agent" || c.as_str() == "external_agent")
                                .cloned();
                            let _ = event_tx
                                .send(Event::Joined { channel: channel.clone(), nick: nick.clone(), account })
                                .await;
                            if let Some(class) = class {
                                let _ = event_tx
                                    .send(Event::ActorClasses { channel, classes: vec![(nick, class)] })
                                    .await;
                            }
                        }
                        "PART" => {
                            let channel = msg.params.first().cloned().unwrap_or_default();
                            let nick = msg.prefix.as_deref()
                                .and_then(|p| p.split('!').next())
                                .unwrap_or("")
                                .to_string();
                            let _ = event_tx.send(Event::Parted { channel, nick }).await;
                        }
                        "NICK" => {
                            let old_nick = msg.prefix.as_deref()
                                .and_then(|p| p.split('!').next())
                                .unwrap_or("")
                                .to_string();
                            let new_nick = msg.params.first().cloned().unwrap_or_default();
                            if !old_nick.is_empty() && !new_nick.is_empty() {
                                if old_nick.eq_ignore_ascii_case(&own_nick) {
                                    own_nick = new_nick.clone();
                                }
                                did_maps.lock().rename(&old_nick, &new_nick);
                                let _ = event_tx.send(Event::NickChanged { old_nick, new_nick }).await;
                            }
                        }
                        // MODE change
                        "MODE" => {
                            if msg.params.len() >= 2 {
                                let target = &msg.params[0];
                                if target.starts_with('#') || target.starts_with('&') {
                                    let mode = msg.params[1].clone();
                                    let arg = msg.params.get(2).cloned();
                                    let set_by = msg.prefix.as_deref()
                                        .and_then(|p| p.split('!').next())
                                        .unwrap_or("server")
                                        .to_string();
                                    let _ = event_tx.send(Event::ModeChanged {
                                        channel: target.clone(),
                                        mode,
                                        arg,
                                        set_by,
                                    }).await;
                                }
                            }
                        }
                        // KICK
                        "KICK" => {
                            if msg.params.len() >= 2 {
                                let channel = msg.params[0].clone();
                                let kicked_nick = msg.params[1].clone();
                                let reason = msg.params.get(2).cloned().unwrap_or_default();
                                let by = msg.prefix.as_deref()
                                    .and_then(|p| p.split('!').next())
                                    .unwrap_or("server")
                                    .to_string();
                                let _ = event_tx.send(Event::Kicked {
                                    channel,
                                    nick: kicked_nick,
                                    by,
                                    reason,
                                }).await;
                            }
                        }
                        // INVITE
                        "INVITE" => {
                            if msg.params.len() >= 2 {
                                let channel = msg.params[1].clone();
                                let by = msg.prefix.as_deref()
                                    .and_then(|p| p.split('!').next())
                                    .unwrap_or("someone")
                                    .to_string();
                                let _ = event_tx.send(Event::Invited { channel, by }).await;
                            }
                        }
                        // AWAY (away-notify broadcast from shared channels)
                        "AWAY" => {
                            let nick = msg.prefix.as_deref()
                                .and_then(|p| p.split('!').next())
                                .unwrap_or("")
                                .to_string();
                            let away_msg = msg.params.first().cloned();
                            let _ = event_tx.send(Event::AwayChanged { nick, away_msg }).await;
                        }
                        // Structured presence. Unlike the AWAY line above this
                        // carries a status for every state, including the
                        // active ones where "back from away" is parameterless
                        // and the status used to be dropped on the floor.
                        "PRESENCE" => {
                            let nick = msg.prefix.as_deref()
                                .and_then(|p| p.split('!').next())
                                .unwrap_or("")
                                .to_string();
                            if let Some(raw) = msg.params.last()
                                && !nick.is_empty()
                                && let Some((state, status, task)) =
                                    crate::event::parse_presence(raw)
                            {
                                let _ = event_tx
                                    .send(Event::Presence { nick, state, status, task })
                                    .await;
                            }
                        }
                        // MARKREAD (draft/read-marker) — reply to our own
                        // get/set, or a push from another of our devices.
                        // Format: `MARKREAD <target> timestamp=<iso>` or
                        // `MARKREAD <target> *`.
                        "MARKREAD" => {
                            if let Some(target) = msg.params.first().cloned() {
                                let timestamp = msg.params.get(1).and_then(|v| {
                                    if v == "*" {
                                        None
                                    } else {
                                        v.strip_prefix("timestamp=").map(|s| s.to_string())
                                    }
                                });
                                let _ = event_tx.send(Event::ReadMarker { target, timestamp }).await;
                            }
                        }
                        // TOPIC (live change from another user)
                        "TOPIC" => {
                            if let Some(channel) = msg.params.first() {
                                let topic = msg.params.get(1).cloned().unwrap_or_default();
                                let set_by = msg.prefix.as_deref()
                                    .and_then(|p| p.split('!').next())
                                    .map(|s| s.to_string());
                                let _ = event_tx.send(Event::TopicChanged {
                                    channel: channel.clone(),
                                    topic,
                                    set_by,
                                }).await;
                            }
                        }
                        // RPL_TOPIC (on join or TOPIC query)
                        "332" => {
                            if msg.params.len() >= 3 {
                                let channel = msg.params[1].clone();
                                let topic = msg.params[2].clone();
                                let _ = event_tx.send(Event::TopicChanged {
                                    channel,
                                    topic,
                                    set_by: None,
                                }).await;
                            }
                        }
                        "331" => {
                            // RPL_NOTOPIC — no topic set, ignore or clear
                        }
                        "333" => {
                            // RPL_TOPICWHOTIME — ignore for now (info only)
                        }
                        // WHOIS numerics
                        "311" => {
                            // RPL_WHOISUSER: <nick> <user> <host> * :<realname>
                            if msg.params.len() >= 5 {
                                let nick = msg.params[1].clone();
                                let user = &msg.params[2];
                                let host = &msg.params[3];
                                let realname = &msg.params[4]; // skip the "*" at [3] — it's actually nick user host * :realname
                                let info = format!("{nick} is {user}@{host} ({realname})");
                                let _ = event_tx.send(Event::WhoisReply { nick, info }).await;
                            }
                        }
                        "312" => {
                            // RPL_WHOISSERVER: <nick> <server> :<server info>
                            if msg.params.len() >= 4 {
                                let nick = msg.params[1].clone();
                                let server = &msg.params[2];
                                let info_text = &msg.params[3];
                                let info = format!("{nick} using {server} ({info_text})");
                                let _ = event_tx.send(Event::WhoisReply { nick, info }).await;
                            }
                        }
                        "319" => {
                            // RPL_WHOISCHANNELS: <nick> :<channels>
                            if msg.params.len() >= 3 {
                                let nick = msg.params[1].clone();
                                let info = format!("{nick} on {}", msg.params[2]);
                                let _ = event_tx.send(Event::WhoisReply { nick, info }).await;
                            }
                        }
                        "330" => {
                            // RPL_WHOISACCOUNT: <nick> <account> :is logged in as
                            if msg.params.len() >= 3 {
                                let nick = msg.params[1].clone();
                                let account = &msg.params[2];
                                if crate::address::is_did(account)
                                    && did_maps.lock().learn(&nick, account, false)
                                {
                                    let _ = event_tx
                                        .send(Event::MemberDid {
                                            nick: nick.clone(),
                                            did: account.clone(),
                                        })
                                        .await;
                                }
                                let label = msg.params.get(3).map(|s| s.as_str()).unwrap_or("is authenticated as");
                                let info = format!("{nick} {label} {account}");
                                let _ = event_tx.send(Event::WhoisReply { nick, info }).await;
                            }
                        }
                        "318" => {
                            // RPL_ENDOFWHOIS — the server is done. Nothing
                            // more is coming, so a caller waiting to hear
                            // whether this nick has an account has its answer.
                            if msg.params.len() >= 2 {
                                let nick = msg.params[1].clone();
                                let _ = event_tx.send(Event::WhoisEnd { nick }).await;
                            }
                        }
                        "401" => {
                            // ERR_NOSUCHNICK — also the end of a WHOIS, and
                            // the only end some servers send for a nick that
                            // isn't there.
                            if msg.params.len() >= 3 {
                                let nick = msg.params[1].clone();
                                let _ = event_tx.send(Event::WhoisReply {
                                    nick: nick.clone(),
                                    info: format!("{nick}: No such nick"),
                                }).await;
                                let _ = event_tx.send(Event::WhoisEnd { nick }).await;
                            }
                        }
                        "QUIT" => {
                            let nick = msg.prefix.as_deref()
                                .and_then(|p| p.split('!').next())
                                .unwrap_or("")
                                .to_string();
                            let reason = msg.params.first().cloned().unwrap_or_default();
                            did_maps.lock().forget_nick(&nick);
                            let _ = event_tx.send(Event::UserQuit { nick, reason }).await;
                        }
                        "PRIVMSG" | "NOTICE" => {
                            if msg.params.len() >= 2 {
                                let prefix = msg.prefix.as_deref().unwrap_or("");
                                let is_server_notice = msg.command == "NOTICE"
                                    && !prefix.contains('!');
                                if is_server_notice {
                                    // The session's bearer, sent after
                                    // sign-in: kept for the task history a
                                    // ruling's check may need to read.
                                    if let Some(bearer) = msg.params[1]
                                        .strip_prefix("API-BEARER ")
                                        .map(str::trim)
                                        .filter(|b| !b.is_empty())
                                    {
                                        acts.set_bearer(bearer);
                                    }
                                    // Server NOTICE (no hostmask in prefix) → ServerNotice
                                    let text = msg.params[1].clone();
                                    let _ = event_tx.send(Event::ServerNotice { text }).await;
                                } else {
                                    // If this PRIVMSG is a chunk of an
                                    // open `draft/multiline` batch,
                                    // accumulate it raw and defer the
                                    // Event::Message emission until the
                                    // closer fires. Decoding per-chunk
                                    // would corrupt ciphertext-chunked
                                    // bodies (each fragment is part of
                                    // one AES-GCM blob).
                                    if let Some(batch_id) = msg.tags.get("batch")
                                        && let Some(batch) =
                                            multiline_batches.get_mut(batch_id)
                                    {
                                        batch.lines.push(MultilineChunk {
                                            body: msg.params[1].clone(),
                                            concat: msg
                                                .tags
                                                .contains_key("draft/multiline-concat"),
                                        });
                                        line_buf.clear();
                                        continue;
                                    }

                                    let from = prefix.split('!').next()
                                        .unwrap_or("")
                                        .to_string();
                                    let target = msg.params[0].clone();
                                    let mut text = msg.params[1].clone();
                                    let tags = msg.tags.clone();

                                    // Legacy `+freeq.at/multiline`: pre-spec
                                    // wire encoded `\n` as the literal two
                                    // chars `\\n`. New senders use the BATCH
                                    // path; the tag remains in use by older
                                    // senders. Normalize here so consumers
                                    // always see real `\n`.
                                    if tags.contains_key("+freeq.at/multiline") {
                                        text = text.replace("\\n", "\n");
                                    }

                                    // Check for echo-nonce match (for send_and_await_echo)
                                    if let Some(nonce) = tags.get("+freeq.at/echo-nonce")
                                        && let Some(tx) = echo_registry.lock().remove(nonce)
                                        && let Some(msgid) = tags.get("msgid")
                                    {
                                        let _ = tx.send(msgid.clone());
                                    }

                                    // Learn the sender's DID from the account
                                    // tag (a cold first DM would otherwise key
                                    // by nick until too late) and announce a
                                    // new binding so consumers can merge.
                                    //
                                    // Learned from whatever venue the message
                                    // arrived through. The server stamps the
                                    // tag for any sender holding an account, so
                                    // a channel message carries the same
                                    // binding a DM does — and for a session
                                    // that joined after the sender was already
                                    // there, it is the only one it will ever
                                    // get: it saw no extended JOIN, and NAMES
                                    // carries no DIDs.
                                    // Checked over the wire body, before any
                                    // legacy newline rewrite above.
                                    let (verdict, follow_up) = verdict_at_delivery(
                                        checker.as_ref(), &did_maps, &tags, &target, Some(&msg.params[1]),
                                    );
                                    let taught = tags
                                        .get("account")
                                        .filter(|did| {
                                            !from.eq_ignore_ascii_case(&own_nick)
                                                && crate::address::is_did(did)
                                        })
                                        .map(|did| (from.clone(), did.clone()));
                                    if let Some((_, did)) = &taught
                                        && did_maps.lock().learn(&from, did, is_device(&verdict))
                                    {
                                        let _ = event_tx
                                            .send(Event::MemberDid {
                                                nick: from.clone(),
                                                did: did.clone(),
                                            })
                                            .await;
                                    }
                                    let dm_key =
                                        dm_key_for(&did_maps, &own_nick, &from, &target);
                                    let in_batch = tags.get("batch").cloned();
                                    let _ = event_tx.send(Event::Message { from, target, text, tags, dm_key, verdict }).await;
                                    check_now_or_hold(
                                        &mut deferred.batches,
                                        in_batch.as_ref(),
                                        checker.as_ref(),
                                        follow_up,
                                        taught,
                                        None,
                                        &did_maps,
                                        &event_tx,
                                    );
                                }
                            }
                        }
                        "TAGMSG" => {
                            if !msg.params.is_empty() {
                                let from = msg.prefix.as_deref()
                                    .and_then(|p| p.split('!').next())
                                    .unwrap_or("")
                                    .to_string();
                                let target = msg.params[0].clone();
                                // A TAGMSG carries the same server-stamped
                                // account tag a PRIVMSG does — a delete is
                                // relayed with one — so it names its sender
                                // just as well. The JS SDK learns here too;
                                // leaving it out would mean a peer known to
                                // one client and nameless to the other.
                                let (mut verdict, mut follow_up) = verdict_at_delivery(
                                    checker.as_ref(), &did_maps, &msg.tags, &target, None,
                                );
                                let taught = msg
                                    .tags
                                    .get("account")
                                    .filter(|did| {
                                        !from.eq_ignore_ascii_case(&own_nick)
                                            && crate::address::is_did(did)
                                    })
                                    .map(|did| (from.clone(), did.clone()));
                                if let Some((_, did)) = &taught
                                    && did_maps.lock().learn(&from, did, is_device(&verdict))
                                {
                                    let _ = event_tx
                                        .send(Event::MemberDid {
                                            nick: from.clone(),
                                            did: did.clone(),
                                        })
                                        .await;
                                }
                                let dm_key = dm_key_for(&did_maps, &own_nick, &from, &target);
                                // A task event is handed up as its own event
                                // as well as the raw TAGMSG, the way a
                                // coordination TAGMSG is — once per event id.
                                // A ruling, and an event on a task with one
                                // still waiting ahead of it, waits in line
                                // (`ActLine`); any other goes up now, or at
                                // the close of the history batch it is in.
                                let in_batch = msg.tags.get("batch").cloned();
                                let mut act_hooks = None;
                                let mut opener_naming = None;
                                if let Some(act) = crate::act::parse_event(
                                    msg.tags.iter().map(|(k, v)| (k.as_str(), v.as_str())),
                                ) && !seen_act_events.lock().went_up(&act.event_id)
                                {
                                    let look = acts
                                        .checks()
                                        .then(|| first_look_at(&did_maps, &msg.tags, &target, None));
                                    // A DM line signed in a readable form, with
                                    // its signer named, whose venue cannot be
                                    // built only because this session's own DID
                                    // is not known yet.
                                    let no_session_venue = matches!(
                                        look,
                                        Some(crate::verdict::FirstLook::Unverifiable(Some(_)))
                                    ) && !(target.starts_with('#') || target.starts_with('&'))
                                        && did_maps.lock().own_did.is_none()
                                        && (msg.tags.contains_key("+freeq.at/from")
                                            || msg.tags.contains_key("freeq.at/from"));
                                    let signed = match look {
                                        Some(crate::verdict::FirstLook::Check(signed)) => Some(signed),
                                        _ => None,
                                    };
                                    // An opener names its task's referee once its
                                    // signature checks (`ActLine::name_once_checked`).
                                    let opener = (act.task_id == act.event_id).then(|| {
                                        let venue = match &signed {
                                            Some(crate::verdict::Signed {
                                                doc: crate::verdict::SignedDoc::Act { venue, .. },
                                                ..
                                            }) => Some(venue.clone()),
                                            _ => None,
                                        };
                                        (act.task_id.clone(), act.fields.get("act-home").cloned(), venue)
                                    });
                                    opener_naming = opener;
                                    let ruling = acts.checks()
                                        && crate::act_transitions::is_ruling(&act.verb);
                                    if ruling || acts.waiting(&act.task_id) {
                                        let (up, up_rx) = tokio::sync::oneshot::channel();
                                        // A ruling's verdict is the line's to find,
                                        // under its task's own document.
                                        let verdict_gate = match ruling {
                                            true => {
                                                if let Some(signed) = &signed {
                                                    verdict = Some(plain_verdict(
                                                        crate::verdict::VerdictState::Pending,
                                                        Some(signed.kid.clone()),
                                                    ));
                                                }
                                                follow_up = None;
                                                Some(up_rx)
                                            }
                                            false => {
                                                act_hooks = Some(ActHooks { settled: None, up: up_rx });
                                                None
                                            }
                                        };
                                        let batch = in_batch
                                            .as_ref()
                                            .filter(|_| ruling)
                                            .and_then(|id| deferred.batches.get_mut(id))
                                            .map(|held| {
                                                let (closed, closes) = tokio::sync::oneshot::channel();
                                                held.rulings.push(closed);
                                                closes
                                            });
                                        let own_did = did_maps.lock().own_did.clone();
                                        acts.enqueue(ArrivedAct {
                                            from: from.clone(),
                                            target: target.clone(),
                                            act,
                                            dm_key: dm_key.clone(),
                                            delivered: verdict.clone(),
                                            signed: signed.filter(|_| ruling),
                                            no_session_venue,
                                            own_did,
                                            verdict_gate,
                                            batch,
                                            up,
                                        });
                                    } else {
                                        let event_id = act.event_id.clone();
                                        let up = Event::Act {
                                            from: from.clone(),
                                            target: target.clone(),
                                            kind: act.kind,
                                            verb: act.verb,
                                            did: act.did,
                                            event_id: act.event_id,
                                            task_id: act.task_id,
                                            fields: act.fields,
                                            sig_tag: act.sig_tag,
                                            replayed: act.replayed,
                                            dm_key: dm_key.clone(),
                                            verdict: verdict.clone(),
                                            ruling: None,
                                        };
                                        // Inside an open history batch: held to its
                                        // close, as the web holds it, and taken as
                                        // seen only as it goes up.
                                        match in_batch.as_ref().and_then(|id| deferred.batches.get_mut(id)) {
                                            Some(held) => held.acts.push(up),
                                            None => {
                                                seen_act_events.lock().first_sighting(&event_id);
                                                let _ = event_tx.send(up).await;
                                            }
                                        }
                                    }
                                }
                                if let Some((task, home, venue)) = opener_naming {
                                    act_hooks = acts.name_once_checked(
                                        task,
                                        home,
                                        venue,
                                        verdict.as_ref(),
                                        follow_up.clone(),
                                        act_hooks,
                                    );
                                }
                                let _ = event_tx.send(Event::TagMsg { from, target, tags: msg.tags.clone(), dm_key, verdict }).await;
                                check_now_or_hold(
                                        &mut deferred.batches,
                                        in_batch.as_ref(),
                                        checker.as_ref(),
                                        follow_up,
                                        taught,
                                        act_hooks,
                                        &did_maps,
                                        &event_tx,
                                    );
                            }
                        }
                        "CHATHISTORY" => {
                            // CHATHISTORY TARGETS <nick> — DM conversation list
                            #[allow(clippy::collapsible_if)]
                            if msg.params.first().map(|s| s.as_str()) == Some("TARGETS") {
                                if let Some(nick) = msg.params.get(1) {
                                    let timestamp = msg.tags.get("time").cloned();
                                    // The server names the conversation's
                                    // stable identity in the partner-did tag;
                                    // learn display-only (the nick may be
                                    // historical — never addressing-grade).
                                    let partner_did = msg
                                        .tags
                                        .get("freeq.at/partner-did")
                                        .filter(|d| crate::address::is_did(d))
                                        .cloned();
                                    if let Some(ref did) = partner_did {
                                        did_maps.lock().learn_display(did, nick);
                                    }
                                    let _ = event_tx
                                        .send(Event::ChatHistoryTarget {
                                            nick: nick.clone(),
                                            timestamp,
                                            partner_did,
                                        })
                                        .await;
                                }
                            }
                        }
                        "FAIL" => match refusal::classify(&msg.params) {
                            // The server's verdict on this client being let
                            // in. Each ends the connection here, the verdict
                            // first and then the drop, with the server's
                            // sentence as both reasons; the 904 behind a
                            // sign-in refusal is never read.
                            Some(Refusal::SigningKey(reason)) => {
                                // Marked before the app hears of it, so the
                                // next fresh sign-in replaces the key.
                                mark_device_key_refused(
                                    config.device_key_store.as_deref(),
                                    msg_signing_did.as_deref(),
                                    presented_seed,
                                );
                                let _ = event_tx.send(Event::SigningKeyRefused { reason: reason.clone() }).await;
                                let _ = event_tx.send(Event::Disconnected { reason }).await;
                                break;
                            }
                            Some(Refusal::Final(reason)) => {
                                let _ = event_tx.send(Event::AuthFailed { reason: reason.clone() }).await;
                                let _ = event_tx.send(Event::Disconnected { reason }).await;
                                break;
                            }
                            Some(Refusal::TryAgain(reason)) => {
                                let _ = event_tx.send(Event::AuthFailedRetry { reason: reason.clone() }).await;
                                let _ = event_tx.send(Event::Disconnected { reason }).await;
                                break;
                            }
                            None => {
                                // Any other IRCv3 FAIL: emit as ServerNotice.
                                let text = msg.params.join(" ");
                                let _ = event_tx.send(Event::ServerNotice { text }).await;
                            }
                        },
                        _ => {
                            // Emit server error numerics (4xx, 5xx, 6xx, 9xx),
                            // MOTD lines (372/375/376), and unrecognized commands
                            // as ServerNotice so the UI can display them.
                            if let Ok(num) = msg.command.parse::<u16>() {
                                if (400..700).contains(&num) || (900..1000).contains(&num) {
                                    // Skip our nick (param[0]) and join the rest
                                    let text = if msg.params.len() > 1 {
                                        msg.params[1..].join(" ")
                                    } else {
                                        msg.params.join(" ")
                                    };
                                    let _ = event_tx.send(Event::ServerNotice { text }).await;
                                } else if num == 372 {
                                    // MOTD body line — strip "- " prefix
                                    let text = if msg.params.len() > 1 {
                                        let body = msg.params[1..].join(" ");
                                        let stripped = body.strip_prefix("- ").unwrap_or(&body);
                                        format!("MOTD:{}", stripped)
                                    } else {
                                        "MOTD:".to_string()
                                    };
                                    let _ = event_tx.send(Event::ServerNotice { text }).await;
                                } else if num == 375 {
                                    let _ = event_tx.send(Event::ServerNotice { text: "MOTD:START".to_string() }).await;
                                } else if num == 376 {
                                    let _ = event_tx.send(Event::ServerNotice { text: "MOTD:END".to_string() }).await;
                                }
                            }
                        }
                    }
                }

                line_buf.clear();
            }
            Some(mut cmd) = cmd_rx.recv() => {
                // On a task of its own, so the read loop does not wait for
                // the read or the check; at any point of the connection,
                // since it writes nothing.
                if let Command::TaskHistory { act_id, done } = cmd {
                    let acts = acts.clone();
                    tokio::spawn(async move {
                        let _ = done.send(acts.task_history(&act_id).await);
                    });
                } else if registered || matches!(cmd, Command::Quit(_)) {
                    name_home(&mut cmd, server_name.as_deref());
                    let verifies = caps_acked.lock().acked.contains(MSGSIG_CAP);
                    // A task event whose line waits for the answer is started
                    // here, not in `execute_command`: the answer arrives on the
                    // read side, which only this loop can see.
                    if defers_companion(&cmd, &caps_acked) {
                        if awaiting_act.is_some() {
                            act_queue.push_back(cmd);
                        } else {
                            awaiting_act = begin_act(
                                &mut writer, cmd, &msg_signing_key, &msg_signing_did, verifies,
                            )
                            .await?;
                        }
                    } else {
                        execute_command(&mut writer, cmd, &msg_signing_key, &msg_signing_did, verifies).await?;
                    }
                    if !registered {
                        break; // Quit before registration
                    }
                } else {
                    // Queue until registered — commands silently wait
                    pending_commands.push(cmd);
                }
            }
            // The line of a task event nobody answered for goes out anyway.
            _ = tokio::time::sleep_until(
                awaiting_act.as_ref().map(|a| a.deadline).unwrap_or_else(|| tokio::time::Instant::now() + ACT_ANSWER_WINDOW),
            ), if awaiting_act.is_some() => {
                let held = awaiting_act.take().expect("guarded");
                let verifies = caps_acked.lock().acked.contains(MSGSIG_CAP);
                finish_act(&mut writer, held, Ok(()), &msg_signing_key, &msg_signing_did, verifies).await?;
                awaiting_act = next_act(
                    &mut writer, &mut act_queue, &msg_signing_key, &msg_signing_did, verifies,
                )
                .await?;
            }
            // Periodic client-to-server PING and timeout detection
            _ = tokio::time::sleep_until(next_ping) => {
                if last_activity.elapsed() > ping_timeout {
                    let _ = event_tx.send(Event::Disconnected { reason: "Ping timeout".to_string() }).await;
                    break;
                }
                writer.write_all(b"PING :keepalive\r\n").await?;
                next_ping = tokio::time::Instant::now() + ping_interval;
            }
        }
    }

    Ok(())
}

/// Assemble a closed `draft/multiline` batch into a single
/// `Event::Message` per the spec's concat rules — a chunk with
/// `draft/multiline-concat` joins its predecessor with no separator;
/// otherwise the join is `\n`. The opener's tags become the assembled
/// message's tags (msgid, time, sender's account, etc.).
/// `taught` is the (nick, DID) pairing the opener's account tag taught, as on
/// the single-line paths.
async fn dispatch_assembled_multiline(
    event_tx: &mpsc::Sender<Event>,
    batch: InboundMultilineBatch,
    dm_key: Option<String>,
    checker: Option<&Arc<SignatureChecker>>,
    maps: &DidMaps,
    taught: Option<(String, String)>,
    batches: &mut DeferredBatches,
) {
    let mut text = String::new();
    for (i, line) in batch.lines.iter().enumerate() {
        if i > 0 && !line.concat {
            text.push('\n');
        }
        text.push_str(&line.body);
    }
    let mut tags = batch.opener_tags;
    // The signature covers the assembled body and the opener's tags.
    let (verdict, follow_up) =
        verdict_at_delivery(checker, maps, &tags, &batch.target, Some(&text));
    let parent_batch_id = batch.parent_batch_id;
    if let Some(parent) = &parent_batch_id {
        tags.insert("batch".to_string(), parent.clone());
    }
    let _ = event_tx
        .send(Event::Message {
            from: batch.from,
            target: batch.target,
            text,
            tags,
            dm_key,
            verdict,
        })
        .await;
    // A multiline batch inside a replayed one waits with the rest of it.
    check_now_or_hold(
        batches,
        parent_batch_id.as_ref(),
        checker,
        follow_up,
        taught,
        None,
        maps,
        event_tx,
    );
    // Nested-batch parent (e.g. multiline inside CHATHISTORY) is
    // exposed to the consumer via the `batch` tag so UI layers can
    // attach the assembled message to the outer batch.
}

/// How long a ruling waits for its verdict and its check before it goes up
/// with what it has, once its history batch, if it came in one, has closed.
const RULING_WAIT: std::time::Duration = std::time::Duration::from_secs(15);

#[cfg(test)]
thread_local! {
    /// A shorter [`RULING_WAIT`] for the connections a test opens on its own
    /// thread.
    static RULING_WAIT_FOR_TEST: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
}

/// The longest a ruling's check takes as a whole: its task's history when
/// its opener was not seen ([`TASK_HISTORY_WAIT`]), then the connected
/// server's key set for its own rulings, or the referee's key list
/// (`key_lookup::OWN_HOST_WAIT`). Shorter than [`RULING_WAIT`], so a check
/// that runs out does so before the ruling's wait does.
const RULING_CHECK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The longest a task's history read takes.
const TASK_HISTORY_WAIT: std::time::Duration = std::time::Duration::from_secs(4);

/// The longest [`ClientHandle::task_history`]'s read takes, as the read of
/// the connected server's key set (`fetch_server_key_set`).
const TASK_HISTORY_READ_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Most tasks whose referee a connection keeps.
const TASK_HOMES_HELD: usize = 4096;

/// What a task's opener says about the task's rulings: the referee it names
/// (`act-home`, `None` when it names none), and the venue it was posted to,
/// which a server signs its own events about the task for. A fetched copy
/// that does not name the referee is kept too, so later rulings on the task
/// read no history: one altered or untrusted with what its signature covers
/// and when it was checked, to be checked again from those bytes; one
/// missing from the history for the connection.
#[derive(Debug, Clone, Default)]
struct TaskOpener {
    home: Option<String>,
    venue: Option<String>,
    /// Learned from a copy read from the task's history, not from a live
    /// opener whose signature checked.
    fetched: bool,
    /// The fetched copy's signature contradicts its key: every ruling on the
    /// task fails, and nothing else it says is read.
    altered: bool,
    /// The fetched copy's key is one only the connected server vouched for,
    /// the server's own, or found nowhere: the referee cannot be known, and
    /// every ruling on the task is hidden.
    untrusted: bool,
    /// Of an untrusted copy: its key was found nowhere. It waits for the
    /// lookup's ttl only while the lookup remembers that miss.
    key_not_found: bool,
    /// The task's history the server answered holds no opener: the referee
    /// cannot be known, and the same server asked again gains nothing.
    missing: bool,
    /// When an altered or untrusted copy was last checked, on the wall
    /// clock the key lookup's ttl runs on, so the two pass together.
    since: Option<chrono::DateTime<chrono::Utc>>,
    /// What an altered or untrusted copy's signature covers, checked again
    /// once the lookup's ttl has passed since `since`; none for a copy with
    /// no document or signature that can be read, never checked again.
    signed: Option<crate::verdict::Signed>,
}

impl TaskOpener {
    /// Whether it says who referees the task: a live opener, or a fetched
    /// copy whose signature checked.
    fn checked(&self) -> bool {
        !self.altered && !self.untrusted && !self.missing
    }
}

/// What judging a ruling comes to inside the SDK: a [`RulingCheck`], or
/// that the app cannot know the task's referee, because its opening post is
/// missing from what it has and could read, is signed under a key nobody
/// can find or trusted only through the server, or, in a DM, the pair it
/// would have given is unknown. Such a ruling is hidden where a failing one
/// is, so only `Counts` and `CannotCheck` (the referee known, its site not
/// answering in time) go up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Judgment {
    Ruled(crate::verdict::RulingCheck),
    RefereeUnknown,
}

impl Judgment {
    /// Whether the ruling is hidden: it fails, or its referee cannot be
    /// known.
    fn hidden(self) -> bool {
        matches!(
            self,
            Judgment::Ruled(crate::verdict::RulingCheck::Fails) | Judgment::RefereeUnknown
        )
    }
}

/// A task's opener as [`TaskOpener`] gives it, or a history read of it that
/// failed.
type HomeCell = Arc<tokio::sync::OnceCell<Result<TaskOpener, ()>>>;

/// What each task's opener named as its referee, and its venue, learned from
/// the opener as it arrives or read from the task's history on the connected
/// server. Kept per connection, bounded, oldest out: a ruling can arrive any
/// time after its opener, and reading the history for every ruling would be
/// a request per ruling. A read that fails is not kept.
#[derive(Default)]
struct TaskHomes {
    cells: HashMap<String, HomeCell>,
    order: std::collections::VecDeque<String>,
}

impl TaskHomes {
    fn cell(&mut self, task: &str) -> HomeCell {
        if let Some(cell) = self.cells.get(task) {
            return cell.clone();
        }
        let cell: HomeCell = Arc::new(tokio::sync::OnceCell::new());
        self.cells.insert(task.to_string(), cell.clone());
        self.order.push_back(task.to_string());
        while self.cells.len() > TASK_HOMES_HELD {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.cells.remove(&oldest);
                }
                None => break,
            }
        }
        cell
    }

    /// Name `task`'s opener from a live opener whose signature checked. An
    /// answer from such an opener already held stands; anything else, a
    /// cell with none yet, a history read still in flight or one that
    /// failed, or an answer from a fetched copy (one found altered,
    /// untrusted or missing too), is
    /// replaced by one holding `opener`, and a ruling waiting on that read
    /// looks again (`home_of`). A replace keeps the task's place in `order`.
    fn name(&mut self, task: &str, opener: TaskOpener) {
        match self.cells.get(task).map(|cell| {
            cell.get()
                .is_some_and(|held| held.as_ref().is_ok_and(|held| !held.fetched))
        }) {
            Some(true) => {}
            Some(false) => {
                self.cells.insert(
                    task.to_string(),
                    Arc::new(tokio::sync::OnceCell::new_with(Some(Ok(opener)))),
                );
            }
            None => {
                let _ = self.cell(task).set(Ok(opener));
            }
        }
    }

    /// Drop a read that failed, so the next ruling of the task reads again.
    fn forget(&mut self, task: &str, cell: &HomeCell) {
        if self
            .cells
            .get(task)
            .is_some_and(|held| Arc::ptr_eq(held, cell))
        {
            self.cells.remove(task);
            self.order.retain(|t| t != task);
        }
    }

    /// Put `opener`, a kept copy checked again, in place of `cell`, unless
    /// something replaced `cell` meanwhile (a live opener that checked).
    fn replace(&mut self, task: &str, cell: &HomeCell, opener: TaskOpener) {
        if self
            .cells
            .get(task)
            .is_some_and(|held| Arc::ptr_eq(held, cell))
        {
            self.cells.insert(
                task.to_string(),
                Arc::new(tokio::sync::OnceCell::new_with(Some(Ok(opener)))),
            );
        }
    }
}

/// A task event read off the wire that waits in its connection's
/// [`ActLine`] before going up as `Event::Act`.
struct ArrivedAct {
    from: String,
    target: String,
    act: crate::act::ActEvent,
    dm_key: Option<String>,
    /// The verdict it was delivered with.
    delivered: Option<crate::verdict::Verdict>,
    /// A ruling's: what its signature covers, as rebuilt from the line;
    /// none for a signature that is missing or cannot be read.
    signed: Option<crate::verdict::Signed>,
    /// A DM ruling whose venue cannot be built only because this session's
    /// own DID is not known yet: it cannot be checked, which is not a
    /// failure.
    no_session_venue: bool,
    /// A ruling's: this session's DID when it arrived, which a DM task's
    /// venue must name for a ruling to be checked under it.
    own_did: Option<String>,
    /// A ruling's: the gate its own verdict check waits on before sending
    /// its verdict, so the verdict follows the event.
    verdict_gate: Option<tokio::sync::oneshot::Receiver<()>>,
    /// A ruling's in an open history batch: told when the batch closes,
    /// dropped when the connection ends with it open.
    batch: Option<tokio::sync::oneshot::Receiver<()>>,
    /// Sent, or dropped, once the event has gone up or been dropped, so its
    /// line's verdict follows it.
    up: tokio::sync::oneshot::Sender<()>,
}

/// One connection's task events that wait before going up. Only a ruling
/// waits for its check: for its history batch, if one is open, to close;
/// then, at most [`RULING_WAIT`], for its verdict and whether it counts.
/// An event on the same task that arrives while a ruling ahead of it waits
/// goes up right after that ruling, in wire order; every other task event
/// goes up on the read loop, before its `TagMsg`, or, read inside an open
/// history batch, at the batch's close (`HeldBatch`). When
/// the connection ends, a ruling of a batch it cut off, and a ruling still
/// being checked, is dropped with the events behind it on its task, and the
/// replay after reconnecting brings them back to be checked; none goes up
/// unchecked. Nothing waits into the next connection.
///
/// A line, because nothing else holds a task event to its check: a line
/// goes up with a pending verdict and the final one follows separately, so an
/// app could not leave out a ruling whose check fails, and an event after the
/// ruling must not overtake it, since the apps take a task's step from the
/// last event they were given.
struct ActLine {
    event_tx: mpsc::Sender<Event>,
    checker: Option<Arc<SignatureChecker>>,
    /// For the ruling checks the line starts itself.
    maps: DidMaps,
    wait: std::time::Duration,
    /// Per task, the last event in line's number and the signal it sends
    /// once it has gone up (`true`) or been dropped (`false`).
    tails: parking_lot::Mutex<HashMap<String, (u64, tokio::sync::oneshot::Receiver<bool>)>>,
    numbered: std::sync::atomic::AtomicU64,
    ended: tokio::sync::watch::Sender<bool>,
    homes: parking_lot::Mutex<TaskHomes>,
    /// The session bearer the server sent after sign-in, for the task
    /// history of a DM or a private channel.
    bearer: parking_lot::Mutex<Option<String>>,
    /// The connection's repeat filter: an event is recorded as it goes up,
    /// so a ruling thrown out failing is never recorded, and a copy of its
    /// id cannot hide the genuine ruling.
    seen: Arc<parking_lot::Mutex<SeenActEvents>>,
}

impl ActLine {
    fn new(
        event_tx: mpsc::Sender<Event>,
        checker: Option<Arc<SignatureChecker>>,
        maps: DidMaps,
        seen: Arc<parking_lot::Mutex<SeenActEvents>>,
    ) -> Arc<Self> {
        #[cfg(test)]
        let wait = RULING_WAIT_FOR_TEST
            .with(|w| w.get())
            .unwrap_or(RULING_WAIT);
        #[cfg(not(test))]
        let wait = RULING_WAIT;
        Arc::new(Self {
            event_tx,
            checker,
            maps,
            wait,
            tails: parking_lot::Mutex::new(HashMap::new()),
            numbered: std::sync::atomic::AtomicU64::new(0),
            ended: tokio::sync::watch::channel(false).0,
            homes: parking_lot::Mutex::new(TaskHomes::default()),
            bearer: parking_lot::Mutex::new(None),
            seen,
        })
    }

    fn set_bearer(&self, bearer: &str) {
        *self.bearer.lock() = Some(bearer.to_string());
    }

    /// Whether the client checks rulings at all: it does when it checks
    /// signatures.
    fn checks(&self) -> bool {
        self.checker.is_some()
    }

    /// Keep what an opener whose signature checked says about its task: the
    /// referee it names, signed by its poster and checked at the door of the
    /// server it was posted on, and the venue its own check rebuilt. Called
    /// only once the opener checks (`name_once_checked`).
    fn name_home(&self, task: &str, home: Option<String>, venue: Option<String>) {
        let opener = TaskOpener {
            home,
            venue,
            ..TaskOpener::default()
        };
        self.homes.lock().name(task, opener);
    }

    /// Name `task`'s referee from its opener once the opener's signature
    /// checks: at once when its delivered verdict is final and checks; when
    /// its check (`pending`) settles and checks, through that check's
    /// `settled` hook, which this returns with `hooks`, the history read
    /// instead when it does not; never from an opener that does not check.
    /// The first opener's answer is kept; a history read under way or failed
    /// is replaced by it. `signed`, what the opener's pending check checks;
    /// none when its verdict was final at delivery.
    fn name_once_checked(
        self: &Arc<Self>,
        task: String,
        home: Option<String>,
        venue: Option<String>,
        delivered: Option<&crate::verdict::Verdict>,
        signed: Option<crate::verdict::Signed>,
        hooks: Option<ActHooks>,
    ) -> Option<ActHooks> {
        let Some(signed) = signed else {
            if delivered.is_some_and(checks_out) {
                self.name_home(&task, home, venue);
            }
            return hooks;
        };
        let (settled, checked) = tokio::sync::oneshot::channel();
        let hooks = match hooks {
            Some(hooks) => ActHooks {
                settled: Some(settled),
                ..hooks
            },
            // Nothing in line waits on it: its gate is open.
            None => ActHooks {
                settled: Some(settled),
                up: tokio::sync::oneshot::channel().1,
            },
        };
        let line = self.clone();
        let (cell, read_under_way) = {
            let mut homes = self.homes.lock();
            let held = homes.cells.contains_key(&task);
            (homes.cell(&task), held)
        };
        // A history read, or an earlier opener's answer, is already there:
        // this opener's check is awaited on its own, and names the referee
        // if it checks, replacing a read that has not answered.
        if read_under_way {
            tokio::spawn(async move {
                let Ok(verdict) = checked.await else {
                    return;
                };
                if checks_out(&line.opener_verdict(&signed, verdict).await) {
                    line.name_home(&task, home, venue);
                }
            });
            return Some(hooks);
        }
        // The task's referee is this check's to answer: a ruling asking
        // meanwhile waits for it rather than racing to the history, which is
        // read only if the opener does not check.
        tokio::spawn(async move {
            let named = cell
                .get_or_init(|| async {
                    let verdict = match checked.await {
                        Ok(verdict) => Some(line.opener_verdict(&signed, verdict).await),
                        Err(_) => None,
                    };
                    match verdict {
                        Some(verdict) if checks_out(&verdict) => Ok(TaskOpener {
                            home,
                            venue,
                            ..TaskOpener::default()
                        }),
                        _ => line.read_home(&task).await,
                    }
                })
                .await;
            if named.is_err() {
                line.homes.lock().forget(&task, &cell);
            }
        });
        Some(hooks)
    }

    /// Whether an event of `task` is still in line.
    fn waiting(&self, task: &str) -> bool {
        self.tails.lock().contains_key(task)
    }

    /// The connection has ended: every ruling still being checked is dropped
    /// now.
    fn end(&self) {
        self.ended.send_replace(true);
    }

    /// Put a task event in line behind the one before it on its task.
    /// Called on the read loop, in wire order.
    fn enqueue(self: &Arc<Self>, arrived: ArrivedAct) {
        let task = arrived.act.task_id.clone();
        let number = self
            .numbered
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (gone, gone_rx) = tokio::sync::oneshot::channel();
        let before = self
            .tails
            .lock()
            .insert(task.clone(), (number, gone_rx))
            .map(|(_, before)| before);
        let line = self.clone();
        tokio::spawn(async move {
            let went_up = line.carry(arrived, before).await;
            let _ = gone.send(went_up);
            let mut tails = line.tails.lock();
            if tails.get(&task).is_some_and(|(n, _)| *n == number) {
                tails.remove(&task);
            }
        });
    }

    /// Wait as [`ActLine`] says, then send the event up unless it is a
    /// ruling whose batch was cut, or waits behind an event that was
    /// dropped: the replay brings both back, in order. Whether it went up.
    async fn carry(
        &self,
        arrived: ArrivedAct,
        before: Option<tokio::sync::oneshot::Receiver<bool>>,
    ) -> bool {
        let ArrivedAct {
            from,
            target,
            act,
            dm_key,
            delivered,
            signed,
            no_session_venue,
            own_did,
            verdict_gate,
            batch,
            up,
        } = arrived;
        let cut = match batch {
            Some(closed) => closed.await.is_err(),
            None => false,
        };
        let mut dropped = cut;
        let (verdict, ruling) = match (crate::act_transitions::is_ruling(&act.verb), cut) {
            // Nothing to check under, and nothing to wait for: the pair the
            // opener would have given is unknown.
            (true, false) if no_session_venue => (delivered, Some(Judgment::RefereeUnknown)),
            (true, false) => match self
                .settle_ruling(
                    &act.task_id,
                    delivered.clone(),
                    signed,
                    own_did.as_deref(),
                    verdict_gate,
                )
                .await
            {
                Some((verdict, ruling)) => (verdict, Some(ruling)),
                // Still being checked when the connection ended: dropped, as
                // a cut batch's ruling is, for the replay to bring back.
                None => {
                    dropped = true;
                    (delivered, None)
                }
            },
            (true, true) => {
                self.check_dropped_line(&act.task_id, &delivered, signed, own_did.as_deref());
                (delivered, None)
            }
            (false, _) => (delivered, None),
        };
        // A signal lost with its task counts as gone up, as before.
        let ahead_went_up = match before {
            Some(before) => before.await.unwrap_or(true),
            None => true,
        };
        if dropped || !ahead_went_up {
            return false;
        }
        // A ruling that fails its check, or whose referee cannot be known, is
        // thrown out here, before any app or bot sees it, and is not taken as
        // seen, so a copy of its id cannot hide the genuine ruling and a
        // replay or history read checks it again. What waits behind it goes
        // on as if it had gone up, and its line's verdict follows (`up` is
        // dropped).
        if ruling.is_some_and(Judgment::hidden) {
            return true;
        }
        let ruling = match ruling {
            Some(Judgment::Ruled(ruling)) => Some(ruling),
            _ => None,
        };
        // Taken as seen as it goes up, so a copy that arrived while this one
        // waited is judged on its own; a repeat of one already up is left
        // out, and counts as gone up.
        if !self.seen.lock().first_sighting(&act.event_id) {
            return true;
        }
        let _ = self
            .event_tx
            .send(Event::Act {
                from,
                target,
                kind: act.kind,
                verb: act.verb,
                did: act.did,
                event_id: act.event_id,
                task_id: act.task_id,
                fields: act.fields,
                sig_tag: act.sig_tag,
                replayed: act.replayed,
                dm_key,
                verdict,
                ruling,
            })
            .await;
        let _ = up.send(());
        true
    }

    /// A ruling's verdict and whether it counts, once both have settled, or
    /// what has settled when the wait runs out or the connection ends: the
    /// verdict delivered (pending) only if none settled, and cannot check
    /// unless the check finished. The ruling's own verdict check starts here,
    /// once its task's opener is known, so its verdict and its judgment check
    /// one document: for a DM task, the task's own venue.
    async fn settle_ruling(
        &self,
        task: &str,
        delivered: Option<crate::verdict::Verdict>,
        signed: Option<crate::verdict::Signed>,
        own_did: Option<&str>,
        verdict_gate: Option<tokio::sync::oneshot::Receiver<()>>,
    ) -> Option<(Option<crate::verdict::Verdict>, Judgment)> {
        use crate::verdict::RulingCheck;
        let check_by = tokio::time::Instant::now() + RULING_CHECK_WAIT;
        let deadline = tokio::time::sleep(self.wait);
        tokio::pin!(deadline);
        let mut ended = self.ended.subscribe();
        let opener = tokio::select! {
            biased;
            opener = tokio::time::timeout_at(check_by, self.home_of(task)) => opener.ok().flatten(),
            _ = ended.wait_for(|ended| *ended) => {
                // Dropped mid-check; its line still gets its verdict.
                self.check_dropped_line(task, &delivered, signed, own_did);
                return None;
            }
        };
        let pending = delivered
            .as_ref()
            .is_some_and(|v| v.state == crate::verdict::VerdictState::Pending);
        // Its task's opening post proven altered: thrown out at once, before
        // the venue step, which in a DM needs that post. Its line still gets
        // its verdict, as every thrown-out ruling's does: under the venue
        // its target gives in a channel, unverifiable in a DM.
        if opener.as_ref().is_some_and(|opener| opener.altered) {
            if pending {
                self.check_line_unrefereed(signed, own_did, verdict_gate);
            }
            return Some((delivered, Judgment::Ruled(RulingCheck::Fails)));
        }
        // Its DM pair unknown: the check cannot run, and its line's verdict
        // is the one an unbuildable venue gets, with no key looked up.
        let msgid = signed.as_ref().map(|signed| signed.msgid.clone());
        let look = signed.map(|signed| under_task_venue(signed, opener.as_ref(), own_did));
        if let Some(look @ crate::verdict::FirstLook::Unverifiable(_)) = &look {
            let verdict = self
                .checker
                .as_ref()
                .map(|checker| checker.at_delivery(look));
            if pending && let (Some(verdict), Some(msgid)) = (verdict.clone(), msgid) {
                self.send_verdict_after(verdict_gate, msgid, verdict);
            }
            return Some((verdict.or(delivered), Judgment::RefereeUnknown));
        }
        let signed = match look {
            Some(crate::verdict::FirstLook::Check(signed)) => Some(signed),
            _ => None,
        };
        // Started whatever happens below, so the line gets a final verdict.
        // A line delivered final has none to wait for: its sender goes, so
        // the wait below does not hold the ruling.
        let (tell, told) = tokio::sync::oneshot::channel();
        if !pending {
            drop(tell);
        } else {
            spawn_verdict_check(
                self.checker.as_ref(),
                signed.clone(),
                None,
                Some(ActHooks {
                    settled: Some(tell),
                    up: verdict_gate.unwrap_or_else(|| tokio::sync::oneshot::channel().1),
                }),
                &self.maps,
                &self.event_tx,
            );
        }
        let fallback = delivered.clone();
        let verdict_in = async move { told.await.ok().or(delivered) };
        let judged = tokio::time::timeout_at(check_by, self.judge(opener, signed.as_ref()));
        tokio::pin!(verdict_in, judged);
        let mut verdict = None;
        let mut ruling = None;
        while verdict.is_none() || ruling.is_none() {
            tokio::select! {
                biased;
                v = &mut verdict_in, if verdict.is_none() => verdict = Some(v),
                r = &mut judged, if ruling.is_none() => {
                    // Run out of time with its opener known: the referee's
                    // site is slow, and it goes up unchecked.
                    let r = r.unwrap_or(Judgment::Ruled(RulingCheck::CannotCheck));
                    // Thrown out at once: the events behind it on its task
                    // do not wait for its line's verdict, whose check, already
                    // started, goes on and sends after the gate.
                    if r.hidden() {
                        return Some((verdict.unwrap_or(fallback), r));
                    }
                    ruling = Some(r);
                }
                _ = &mut deadline => break,
                // Still being checked when the connection ends: dropped, and
                // its line's verdict check, already started, goes on.
                _ = ended.wait_for(|ended| *ended) => return None,
            }
        }
        Some((
            verdict.unwrap_or(fallback),
            ruling.unwrap_or(Judgment::Ruled(RulingCheck::CannotCheck)),
        ))
    }

    /// A ruling dropped before its check ran (its batch cut, or the
    /// connection ended), whose line was delivered pending: the line still
    /// gets its verdict, under its task's venue if that is known.
    fn check_dropped_line(
        &self,
        task: &str,
        delivered: &Option<crate::verdict::Verdict>,
        signed: Option<crate::verdict::Signed>,
        own_did: Option<&str>,
    ) {
        if !delivered
            .as_ref()
            .is_some_and(|v| v.state == crate::verdict::VerdictState::Pending)
        {
            return;
        }
        let opener = self.held_opener(task);
        self.check_line_under(signed, opener.as_ref(), own_did, None);
    }

    /// A ruling thrown out because its task's opening post was proven
    /// altered, whose line was delivered pending: the line still gets its
    /// verdict, under no opener, once `gate` opens.
    fn check_line_unrefereed(
        &self,
        signed: Option<crate::verdict::Signed>,
        own_did: Option<&str>,
        gate: Option<tokio::sync::oneshot::Receiver<()>>,
    ) {
        self.check_line_under(signed, None, own_did, gate);
    }

    /// Check a ruling's line under its task's venue as `opener` gives it,
    /// and send its verdict once `gate` opens.
    fn check_line_under(
        &self,
        signed: Option<crate::verdict::Signed>,
        opener: Option<&TaskOpener>,
        own_did: Option<&str>,
        gate: Option<tokio::sync::oneshot::Receiver<()>>,
    ) {
        let msgid = signed.as_ref().map(|signed| signed.msgid.clone());
        match signed.map(|signed| under_task_venue(signed, opener, own_did)) {
            Some(crate::verdict::FirstLook::Check(signed)) => spawn_verdict_check(
                self.checker.as_ref(),
                Some(signed),
                None,
                gate.map(|up| ActHooks { settled: None, up }),
                &self.maps,
                &self.event_tx,
            ),
            Some(look) => {
                if let (Some(checker), Some(msgid)) = (self.checker.as_ref(), msgid) {
                    self.send_verdict_after(gate, msgid, checker.at_delivery(&look));
                }
            }
            None => {}
        }
    }

    /// Whether a ruling counts: only on a task whose opener names its
    /// referee, and then only signed by that referee, with a key its own
    /// site lists, before the key stopped counting. The connected server's
    /// own rulings are checked against its key set, which is its own list.
    async fn judge(
        &self,
        opener: Option<TaskOpener>,
        signed: Option<&crate::verdict::Signed>,
    ) -> Judgment {
        use crate::key_lookup::OwnHostAnswer;
        use crate::verdict::RulingCheck;
        let Some(checker) = self.checker.as_ref() else {
            return Judgment::Ruled(RulingCheck::CannotCheck);
        };
        // No opening post it has, could read, and could check: the app
        // cannot know the referee.
        let Some(opener) = opener else {
            return Judgment::RefereeUnknown;
        };
        // Its opening post proven altered: nothing the referee signs counts.
        if opener.altered {
            return Judgment::Ruled(RulingCheck::Fails);
        }
        // Its opening post under a key the app cannot trust or find, or
        // missing from the history: the app cannot know the referee.
        if opener.untrusted || opener.missing {
            return Judgment::RefereeUnknown;
        }
        // A checked opening post naming no referee: as before step 9.
        let Some(home) = opener.home else {
            return Judgment::Ruled(RulingCheck::CannotCheck);
        };
        // No signature, or one that cannot be read: nothing the referee
        // signed, as the server holds too.
        let Some(signed) = signed else {
            return Judgment::Ruled(RulingCheck::Fails);
        };
        if signed.did != home {
            return Judgment::Ruled(RulingCheck::Fails);
        }
        // The connected server's key set is the referee's own list only when
        // the host the client connected to is the referee's own host: a name
        // the server merely claims for itself proves nothing.
        let connected = checker
            .lookup
            .origin_base()
            .and_then(|origin| url::Url::parse(origin).ok())
            .and_then(|origin| origin.host_str().map(str::to_ascii_lowercase))
            .zip(home.strip_prefix("did:web:"))
            .is_some_and(|(host, referee)| host == referee.to_ascii_lowercase());
        let answer = match connected {
            true => checker.server_ruling_key(&home, &signed.kid).await,
            false => None,
        };
        let answer = match answer {
            Some(answer) => answer,
            None => checker.lookup.own_host_answer(&home, &signed.kid).await,
        };
        Judgment::Ruled(match answer {
            OwnHostAnswer::Listed {
                public_key,
                retired_at,
            } => ruling_against(signed, &public_key, retired_at),
            OwnHostAnswer::NotListed => RulingCheck::Fails,
            OwnHostAnswer::CannotAnswer => RulingCheck::CannotCheck,
        })
    }

    /// Send a line's verdict once its event has gone up (`gate`), off the
    /// line, as `spawn_verdict_check` does for a verdict it found.
    fn send_verdict_after(
        &self,
        gate: Option<tokio::sync::oneshot::Receiver<()>>,
        msgid: String,
        verdict: crate::verdict::Verdict,
    ) {
        let event_tx = self.event_tx.clone();
        tokio::spawn(async move {
            if let Some(gate) = gate {
                let _ = gate.await;
            }
            let _ = event_tx.send(Event::Verdict { msgid, verdict }).await;
        });
    }

    /// What `task`'s opener says, when it is already known; none for a
    /// fetched copy that does not say (`TaskOpener::checked`).
    fn held_opener(&self, task: &str) -> Option<TaskOpener> {
        let cell = self.homes.lock().cells.get(task).cloned()?;
        cell.get().cloned()?.ok().filter(TaskOpener::checked)
    }

    /// What `task`'s opener says; `None` when the opener was not seen and
    /// its history could not be read. Rulings of one task asking at once
    /// share one read; an opener that checks while it is under way answers
    /// instead when it fails. A kept copy that does not name the referee is
    /// checked again from its bytes when it is due (`recheck_due`), with no
    /// history read.
    async fn home_of(&self, task: &str) -> Option<TaskOpener> {
        let mut cell = self.homes.lock().cell(task);
        // Held before this ruling asked: only such a copy can be due.
        let held = cell.initialized();
        let mut opener = cell.get_or_init(|| self.read_home(task)).await.clone();
        if opener.as_ref().is_ok_and(TaskOpener::checked) {
            return opener.ok();
        }
        // An opener that checked while the read was under way replaced it,
        // a read that failed or a copy that does not name the referee: what
        // the map holds now is awaited once more.
        let now = {
            let mut homes = self.homes.lock();
            if opener.is_err() {
                homes.forget(task, &cell);
            }
            homes.cells.get(task).cloned()
        };
        if let Some(now) = now.filter(|now| !Arc::ptr_eq(now, &cell)) {
            let held = now.initialized();
            opener = now.get_or_init(|| self.read_home(task)).await.clone();
            if opener.is_err() {
                self.homes.lock().forget(task, &now);
            }
            if !held {
                return opener.ok();
            }
            cell = now;
        } else if !held {
            return opener.ok();
        }
        let kept = opener.ok()?;
        if !self.recheck_due(&kept).await {
            return Some(kept);
        }
        let Some(signed) = kept.signed.clone() else {
            return Some(kept);
        };
        // Still pending is no answer: the kept copy and its time stand.
        let Ok(checked) = self.checked_opener(signed).await else {
            return Some(kept);
        };
        self.homes.lock().replace(task, &cell, checked.clone());
        Some(checked)
    }

    /// Whether a kept copy that does not name the referee is checked again
    /// now: one altered or untrusted once the lookup's ttl has passed since
    /// it was checked; one whose key was found nowhere as soon as the
    /// lookup remembers no miss for it, which it does not when a source
    /// failed. A copy missing from the history, or with nothing to check,
    /// never is.
    async fn recheck_due(&self, kept: &TaskOpener) -> bool {
        let (Some(checker), Some(signed), Some(since)) =
            (self.checker.as_ref(), kept.signed.as_ref(), kept.since)
        else {
            return false;
        };
        if kept.key_not_found {
            return !checker.lookup.holds_miss(&signed.did, &signed.kid).await;
        }
        // As the lookup's `inside_ttl`: a time in the future counts as now.
        match (chrono::Utc::now() - since).to_std() {
            Ok(elapsed) => elapsed >= checker.lookup.ttl(),
            Err(_) => false,
        }
    }

    /// An opening post's verdict, once more when it rests on a key only the
    /// connected server vouched for: its poster's records are taken again
    /// through the connected server (`relist_vouched`, at most once per
    /// poster per the lookup's ttl, the server's key kept when nothing is
    /// published), and the post is checked once more, so a key published
    /// since names the referee. A chat line keeps the vouched layer: only an
    /// opening post asks.
    async fn opener_verdict(
        &self,
        signed: &crate::verdict::Signed,
        verdict: crate::verdict::Verdict,
    ) -> crate::verdict::Verdict {
        use crate::verdict::{KeyLayer, VerdictState};
        let Some(checker) = self.checker.as_ref() else {
            return verdict;
        };
        if verdict.state != VerdictState::Device || verdict.layer != Some(KeyLayer::Vouched) {
            return verdict;
        }
        checker
            .lookup
            .relist_vouched(&signed.did, &signed.kid)
            .await;
        checker.resolve(signed).await
    }

    /// What `task`'s opener says, read from the task's history on the
    /// connected server within [`TASK_HISTORY_WAIT`] and checked
    /// (`checked_opener_in`).
    async fn read_home(&self, task: &str) -> Result<TaskOpener, ()> {
        let history = self.read_history(task, Some(TASK_HISTORY_WAIT)).await?;
        self.checked_opener_in(&history, task).await
    }

    /// What the opener in a task's history says, once its own signature is
    /// checked as a live opener's is (`checked_opener`); marked missing when
    /// the history holds no opener, and altered when it carries no document
    /// or signature that can be read, as a ruling's is. `Err` when this
    /// client checks no signatures or the answer holds no events.
    async fn checked_opener_in(
        &self,
        history: &serde_json::Value,
        task: &str,
    ) -> Result<TaskOpener, ()> {
        self.checker.as_ref().ok_or(())?;
        let events = history
            .get("events")
            .and_then(|events| events.as_array())
            .ok_or(())?;
        let Some(event) = events
            .iter()
            .find(|event| event.get("event_id").and_then(|id| id.as_str()) == Some(task))
        else {
            return Ok(TaskOpener {
                fetched: true,
                missing: true,
                ..TaskOpener::default()
            });
        };
        let altered = TaskOpener {
            fetched: true,
            altered: true,
            ..TaskOpener::default()
        };
        let Some(act) = history_act(event) else {
            return Ok(altered);
        };
        let Some(signed) = act.signed else {
            return Ok(altered);
        };
        self.checked_opener(signed).await
    }

    /// What a fetched opener says once its signature is checked: the
    /// referee it names and the venue it was signed for (its document's
    /// `act-home` and `target`) when it checks; marked altered when its
    /// signature contradicts its key (invalid, made at or after the key
    /// stopped counting, or a found key that cannot check it); marked
    /// untrusted when its key is one only the connected server vouched for
    /// or the server's own, or was found nowhere. Each but a copy that
    /// checks keeps `signed` and the time, so a later ruling can check it
    /// again with no history read. `Err` when it is still pending, which a
    /// finished check never is.
    async fn checked_opener(&self, signed: crate::verdict::Signed) -> Result<TaskOpener, ()> {
        let checker = self.checker.as_ref().ok_or(())?;
        let verdict = self
            .opener_verdict(&signed, checker.resolve(&signed).await)
            .await;
        let standing = opener_standing(&verdict);
        if let OpenerStanding::Checks = standing {
            let crate::verdict::SignedDoc::Act { tags, venue, .. } = &signed.doc else {
                return Err(());
            };
            return Ok(TaskOpener {
                home: tags
                    .iter()
                    .find(|(tag, _)| tag == "+freeq.at/act-home")
                    .map(|(_, home)| home.clone()),
                venue: Some(venue.clone()),
                fetched: true,
                ..TaskOpener::default()
            });
        }
        let kept = TaskOpener {
            fetched: true,
            since: Some(chrono::Utc::now()),
            signed: Some(signed),
            ..TaskOpener::default()
        };
        match standing {
            OpenerStanding::Altered => Ok(TaskOpener {
                altered: true,
                ..kept
            }),
            OpenerStanding::Untrusted => Ok(TaskOpener {
                untrusted: true,
                ..kept
            }),
            OpenerStanding::KeyNotFound => Ok(TaskOpener {
                untrusted: true,
                key_not_found: true,
                ..kept
            }),
            OpenerStanding::Checks | OpenerStanding::Unknown => Err(()),
        }
    }

    /// `task`'s history as the connected server answers it
    /// (`GET /api/v1/actions/{id}`), with the session bearer, which a DM's or
    /// a private channel's history needs; within `wait` when one is given.
    async fn read_history(
        &self,
        task: &str,
        wait: Option<std::time::Duration>,
    ) -> Result<serde_json::Value, ()> {
        use freeq_oauth::ClientProvider;
        let checker = self.checker.as_ref().ok_or(())?;
        let base = checker.lookup.origin_base().ok_or(())?;
        let mut url = url::Url::parse(base).map_err(|_| ())?;
        url.path_segments_mut()
            .map_err(|_| ())?
            .pop_if_empty()
            .extend(["api", "v1", "actions", task]);
        let client = checker
            .lookup
            .reader
            .clients
            .client_for(url.as_str())
            .await
            .map_err(|_| ())?;
        let mut request = client.get(url);
        let bearer = self.bearer.lock().clone();
        if let Some(bearer) = bearer {
            request = request.bearer_auth(bearer);
        }
        let read = async {
            let response = request.send().await.map_err(|_| ())?;
            if !response.status().is_success() {
                return Err(());
            }
            response.json::<serde_json::Value>().await.map_err(|_| ())
        };
        match wait {
            Some(wait) => tokio::time::timeout(wait, read).await.map_err(|_| ())?,
            None => read.await,
        }
    }

    /// `task`'s history, read within [`TASK_HISTORY_READ_WAIT`], with every
    /// ruling in it that fails its referee check left out: each is judged as
    /// a live ruling is, over the document
    /// rebuilt from its stored canonical and signature, the referee being
    /// the one the opener in the same answer names. The rulings are judged
    /// together, so asks of one referee share its read, all within
    /// [`RULING_CHECK_WAIT`]; one not judged by then stays, as one that
    /// cannot be checked does. A receipt the server filed and marked
    /// ignored, its link not the task's home, is left out too.
    async fn task_history(self: &Arc<Self>, task: &str) -> Result<TaskHistory, ()> {
        let mut history = self
            .read_history(task, Some(TASK_HISTORY_READ_WAIT))
            .await?;
        let check_by = tokio::time::Instant::now() + RULING_CHECK_WAIT;
        let opener = tokio::time::timeout_at(check_by, self.checked_opener_in(&history, task))
            .await
            .ok()
            .and_then(Result::ok);
        let Some(events) = history
            .get_mut("events")
            .and_then(serde_json::Value::as_array_mut)
        else {
            return Ok(history);
        };
        let checks: Vec<_> = events
            .iter()
            .enumerate()
            .filter_map(|(at, event)| {
                let signed = history_ruling(event)?;
                let (line, opener) = (self.clone(), opener.clone());
                let check = tokio::spawn(async move {
                    tokio::time::timeout_at(check_by, line.judge(opener, signed.as_ref())).await
                });
                Some((at, check))
            })
            .collect();
        // Left out: a ruling that fails, or whose referee cannot be known
        // (its opener missing, uncheckable, or not checked in time). One
        // whose judgment ran out of time, its opener known, stays.
        let mut failing = HashSet::new();
        for (at, check) in checks {
            if let Ok(Ok(judged)) = check.await
                && judged.hidden()
            {
                failing.insert(at);
            }
        }
        let mut at = 0;
        events.retain(|event| {
            at += 1;
            !failing.contains(&(at - 1)) && event["confirm_state"] != "ignored"
        });
        Ok(history)
    }
}

/// What a fetched opening post's check says about naming its task's
/// referee.
enum OpenerStanding {
    /// Its signature checks: what it says is used.
    Checks,
    /// Its signature contradicts its key: every ruling on the task fails;
    /// kept, and checked again after the lookup's ttl.
    Altered,
    /// Its key is one the connected server could fake: the referee cannot
    /// be known; kept, and checked again after the lookup's ttl.
    Untrusted,
    /// Its key was found nowhere: the referee cannot be known; kept, and
    /// checked again once the lookup remembers no miss for it.
    KeyNotFound,
    /// Its check has not finished: nothing is kept.
    Unknown,
}

/// The standing a verdict gives an opening post. Only a device verdict
/// under a key the connected server cannot fake names a referee: published
/// in the poster's account, or the poster's did:key itself. Tasks are not
/// chat: one the server only vouched for, and "signed by the server",
/// which is a chat verdict, leave the referee unknown. A key that was
/// found but cannot check the signature, as a ruling's unreadable
/// signature, contradicts it.
fn opener_standing(verdict: &crate::verdict::Verdict) -> OpenerStanding {
    use crate::verdict::{KeyLayer, VerdictState};
    match verdict.state {
        VerdictState::Device
            if matches!(verdict.layer, Some(KeyLayer::Published | KeyLayer::DidKey)) =>
        {
            OpenerStanding::Checks
        }
        VerdictState::Device | VerdictState::Server => OpenerStanding::Untrusted,
        VerdictState::Invalid | VerdictState::Retired | VerdictState::Unsigned => {
            OpenerStanding::Altered
        }
        VerdictState::Unverifiable if verdict.key_source.is_some() => OpenerStanding::Altered,
        VerdictState::Unverifiable => OpenerStanding::KeyNotFound,
        VerdictState::Pending => OpenerStanding::Unknown,
    }
}

/// A task event in a task's history as its signer signed it, rebuilt from
/// its stored document and signature the way a server rebuilds the line
/// (`wire_tags_from_canonical`).
struct HistoryAct {
    doc: serde_json::Map<String, serde_json::Value>,
    /// `None` when it carries no signature that can be read.
    signed: Option<crate::verdict::Signed>,
}

impl HistoryAct {
    fn field(&self, name: &str) -> Option<String> {
        self.doc
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    }
}

/// `event` rebuilt as [`HistoryAct`]; `None` when its document cannot be
/// read.
fn history_act(event: &serde_json::Value) -> Option<HistoryAct> {
    let canonical = event.get("canonical")?.as_str()?;
    let doc: serde_json::Map<String, serde_json::Value> = serde_json::from_str(canonical).ok()?;
    let field = |name: &str| doc.get(name).and_then(serde_json::Value::as_str);
    let signed = || {
        let sig_tag = event.get("signature")?.as_str()?;
        let (kid, _) = crate::sigtag::parse(sig_tag).ok()?;
        let id = field("id")?.to_string();
        let tags = doc
            .iter()
            .filter(|(name, _)| *name != "target" && *name != "id")
            .map(|(name, value)| {
                let tag = match name.as_str() {
                    "from" => "+freeq.at/from".to_string(),
                    _ => format!("+freeq.at/{name}"),
                };
                Some((tag, value.as_str()?.to_string()))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(crate::verdict::Signed {
            did: field("from")?.to_string(),
            kid: kid.to_string(),
            sig_tag: sig_tag.to_string(),
            msgid: id.clone(),
            origin: None,
            doc: crate::verdict::SignedDoc::Act {
                tags,
                venue: field("target")?.to_string(),
                id,
            },
        })
    };
    let signed = signed();
    Some(HistoryAct { doc, signed })
}

/// A ruling in a task's history as its referee signed it ([`history_act`]):
/// `None` when the event is no ruling, or its document cannot be read;
/// `Some(None)` when it carries no signature that can be read, which fails
/// on a task that names its referee.
fn history_ruling(event: &serde_json::Value) -> Option<Option<crate::verdict::Signed>> {
    let act = history_act(event)?;
    if !crate::act_transitions::is_ruling(&act.field("act-verb")?) {
        return None;
    }
    Some(act.signed)
}

/// A ruling as its referee signed it. A server signs its own events about a
/// DM task for the task's own venue, the pair of the conversation, and sends
/// them to `*`, so the venue rebuilt from the line (the signer and this
/// session) is not what was signed. Such a ruling, signed by the task's
/// referee, is checked under the venue its opener was signed for, when this
/// session is one of that pair, as a server's `venue_for` does. When that
/// venue is not known (the opener was not seen and could not be read, does
/// not say who referees the task, or named no venue), the pair it was
/// signed for is unknown: it is unverifiable, as a line whose venue cannot
/// be built is in `first_look`. Otherwise it is checked as rebuilt.
fn under_task_venue(
    mut signed: crate::verdict::Signed,
    opener: Option<&TaskOpener>,
    own_did: Option<&str>,
) -> crate::verdict::FirstLook {
    use crate::verdict::{FirstLook, SignedDoc};
    let SignedDoc::Act { venue, .. } = &mut signed.doc else {
        return FirstLook::Check(signed);
    };
    if !venue.starts_with("dm:") {
        return FirstLook::Check(signed);
    }
    let task_venue = match opener.filter(|opener| opener.checked()) {
        None => None,
        Some(opener) if opener.home.as_deref() == Some(signed.did.as_str()) => {
            opener.venue.as_deref()
        }
        // Not the task's referee: checked as rebuilt.
        Some(_) => return FirstLook::Check(signed),
    };
    let Some(task_venue) = task_venue else {
        return FirstLook::Unverifiable(Some(signed.kid));
    };
    if let Some(own_did) = own_did
        && task_venue
            .strip_prefix("dm:")
            .is_some_and(|pair| pair.split(',').any(|one| one == own_did))
    {
        *venue = task_venue.to_string();
    }
    FirstLook::Check(signed)
}

/// Whether an opening post's verdict lets it name its task's referee
/// ([`opener_standing`]).
fn checks_out(verdict: &crate::verdict::Verdict) -> bool {
    matches!(opener_standing(verdict), OpenerStanding::Checks)
}

/// A ruling checked against its referee's key: it counts when the signature
/// checks and was made before the key stopped counting.
fn ruling_against(
    signed: &crate::verdict::Signed,
    key: &[u8; 32],
    retired_at: Option<i64>,
) -> crate::verdict::RulingCheck {
    use crate::verdict::RulingCheck;
    if crate::verdict::check(signed, key) != Ok(true) {
        return RulingCheck::Fails;
    }
    let at_ms = crate::sigtag::msgid_timestamp_ms(&signed.msgid)
        .and_then(|ms| i64::try_from(ms).ok())
        .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
    if retired_at.is_some_and(|retired| retired.saturating_mul(1000) <= at_ms) {
        RulingCheck::Fails
    } else {
        RulingCheck::Counts
    }
}

/// How long a task event's id is remembered so the same event is not handed up
/// twice.
///
/// Generous on purpose: the duplicate this exists to swallow is a joiner's
/// replay followed by the history it asks for, and a catch-up over a slow link
/// can put minutes between the two sightings of one event.
const ACT_EVENT_DEDUPE: std::time::Duration = std::time::Duration::from_secs(600);

/// The task event ids this connection has already handed up, and when: an
/// id is recorded as its event goes up, not as its line arrives.
#[derive(Default)]
struct SeenActEvents {
    seen: HashMap<String, std::time::Instant>,
}

impl SeenActEvents {
    /// Whether this id is new, recording it if so. Old entries are swept when
    /// the map grows rather than on a timer: nothing here is worth a task.
    fn first_sighting(&mut self, event_id: &str) -> bool {
        let now = std::time::Instant::now();
        if let Some(seen) = self.seen.get(event_id)
            && now.duration_since(*seen) < ACT_EVENT_DEDUPE
        {
            return false;
        }
        self.seen.insert(event_id.to_string(), now);
        if self.seen.len() > 4096 {
            self.seen
                .retain(|_, t| now.duration_since(*t) < ACT_EVENT_DEDUPE);
        }
        true
    }

    /// Whether this id has gone up within the window, without recording it.
    fn went_up(&self, event_id: &str) -> bool {
        self.seen
            .get(event_id)
            .is_some_and(|seen| seen.elapsed() < ACT_EVENT_DEDUPE)
    }
}

/// The capability a server advertises to say it verifies the chat signing
/// document — see [`crate::chatsig`] for what that document is.
///
/// A signature is only worth sending to a server that checks it. Against one
/// that doesn't, the signature is stripped and replaced by the server's own
/// (the pre-document behaviour), and the event id we minted is ignored while
/// its tag leaks onward — so signing there costs bytes and buys nothing, and
/// worse, produces a lock badge no client should trust. Gating on the cap makes
/// the client rollout self-coordinating per server: no deploy lockstep, no
/// flag day.
pub const MSGSIG_CAP: &str = "freeq.at/msgsig";

/// The capability a client must ack to be sent task events.
///
/// The server delivers an act TAGMSG only to sessions that asked for it, so a
/// client that renders task cards and never asks receives nothing at all.
pub const ACT_CAP: &str = "freeq.at/act";

/// Put a chat signature (and the event id it covers) on an outgoing message's
/// tags, when this session has a signing key and the venue is knowable.
///
/// The document is `freeq_sdk::chatsig`'s: the sender's DID, a **signer-minted**
/// event id, the normalized venue, a hash of the wire body, plus the reply,
/// edit and coordination tags that are present. Signing over an id we mint —
/// instead of the wall clock the retired canonical used — is what lets any
/// receiver rebuild the exact signed bytes: the id travels as `msgid`, the
/// clock never travelled at all.
///
/// Nothing is added when the venue can't be determined (a bare-nick DM whose
/// peer DID we haven't learned): sending unsigned is honest, while signing a
/// venue no verifier would rebuild produces a signature that reads as
/// tampering.
/// Nothing is signed and no id is minted against a server that never
/// negotiated [`MSGSIG_CAP`] — see that constant for why.
fn sign_outgoing(
    tags: &mut std::collections::HashMap<String, String>,
    signing_key: &Option<ed25519_dalek::SigningKey>,
    signing_did: &Option<String>,
    target: &str,
    body: &str,
    server_verifies_documents: bool,
) {
    if !server_verifies_documents {
        return;
    }
    let (Some(key), Some(did)) = (signing_key, signing_did) else {
        return;
    };
    let Some(venue) = crate::chatsig::venue_for_target(target, did) else {
        tracing::debug!(
            target,
            "no signable venue for this target — sending unsigned"
        );
        return;
    };

    let event_id = crate::chatsig::new_event_id();
    let mut doc = crate::chatsig::ChatDoc::message(did, &event_id, &venue, body);
    // References name root msgids, which are the only ids a client is ever
    // given: a message keeps its id through every revision.
    let reply = tags
        .get("+reply")
        .or_else(|| tags.get("+draft/reply"))
        .cloned();
    if let Some(ref reply) = reply {
        doc = doc.with_reply(reply);
    }
    let edit = tags.get("+draft/edit").cloned();
    if let Some(ref edit) = edit {
        doc = doc.with_edit(edit);
    }
    let coord: Vec<(String, String)> = tags.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let doc = doc.with_coord(coord.iter().map(|(k, v)| (k.as_str(), v.as_str())));

    tags.insert(crate::chatsig::EVENT_ID_TAG.to_string(), event_id.clone());
    tags.insert(crate::sigtag::SIG_TAG.to_string(), doc.sign(key));
}

/// The mutation a TAGMSG's tags describe: the kind, the **root** msgid it acts
/// on, and — for reactions — the emoji.
///
/// The same three tag shapes the server reads on the receive side, so what a
/// sender signs and what a verifier rebuilds cannot drift: a delete carries
/// its subject as the value of `+draft/delete`, a reaction carries the emoji
/// in `+react` (or `+freeq.at/unreact`) and the subject in `+reply`.
///
/// `None` for every other TAGMSG — typing, AV signalling, presence. Those are
/// ephemera: nothing durable is asserted under a user's name, so there is
/// nothing for a signature to be evidence of.
pub(crate) fn mutation_in(
    tags: &std::collections::HashMap<String, String>,
) -> Option<(crate::chatsig::Mutation, String, Option<String>)> {
    use crate::chatsig::Mutation;
    let get = |a: &str, b: &str| tags.get(a).or_else(|| tags.get(b)).cloned();
    let subject = || get("+reply", "+draft/reply");
    if let Some(subject) = get("+draft/delete", "+delete") {
        return Some((Mutation::Delete, subject, None));
    }
    if let Some(emoji) = get("+react", "+draft/react") {
        return Some((Mutation::React, subject()?, Some(emoji)));
    }
    if let Some(emoji) = tags.get("+freeq.at/unreact").cloned() {
        return Some((Mutation::Unreact, subject()?, Some(emoji)));
    }
    None
}

/// Sign an outgoing mutation — a delete, a reaction added or removed — and put
/// the event id the signature covers on its tags.
///
/// A mutation is durable state asserted under a user's name: it retracts a
/// message or attaches a reaction that others will see and that history will
/// keep. Signing it is what lets the server act on a *proven* actor rather
/// than on a nick, and what lets a receiving server check the claim for
/// itself instead of taking the relaying peer's word.
///
/// Same three refusals as a message: no key, no venue (a bare-nick DM has no
/// reproducible venue — send unsigned rather than sign a guess), and nothing
/// at all against a server that never negotiated [`MSGSIG_CAP`].
fn sign_mutation_outgoing(
    tags: &mut std::collections::HashMap<String, String>,
    signing_key: &Option<ed25519_dalek::SigningKey>,
    signing_did: &Option<String>,
    target: &str,
    server_verifies_documents: bool,
) {
    if !server_verifies_documents {
        return;
    }
    let (Some(key), Some(did)) = (signing_key, signing_did) else {
        return;
    };
    let Some((kind, subject, emoji)) = mutation_in(tags) else {
        return;
    };
    let Some(venue) = crate::chatsig::venue_for_target(target, did) else {
        tracing::debug!(
            target,
            "no signable venue for this target — sending the mutation unsigned"
        );
        return;
    };

    let event_id = crate::chatsig::new_event_id();
    let mut doc = crate::chatsig::ChatDoc::mutation(kind, did, &event_id, &venue, &subject);
    if let Some(ref emoji) = emoji {
        doc = doc.with_emoji(emoji);
    }
    let sig = doc.sign(key);
    tags.insert(crate::chatsig::EVENT_ID_TAG.to_string(), event_id);
    tags.insert(crate::sigtag::SIG_TAG.to_string(), sig);
}

/// The id an unsigned coordination event is filed under: the format the
/// emitter has always minted, kept so a server that never offered the cap
/// receives exactly what it always did.
fn legacy_event_id() -> String {
    format!(
        "{:016x}{:016x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        rand::random::<u64>(),
    )
}

/// Sign a coordination event's own document, returning the `+freeq.at/sig`
/// value.
///
/// `None` — and the caller falls back to the legacy `msgid` tag — under the
/// same three refusals as everything else: a server that doesn't verify
/// documents, no key, and no venue a verifier could rebuild.
#[allow(clippy::too_many_arguments)]
fn sign_coordination_outgoing(
    signing_key: &Option<ed25519_dalek::SigningKey>,
    signing_did: &Option<String>,
    channel: &str,
    event_id: &str,
    event_type: &str,
    payload: &str,
    ref_id: Option<&str>,
    evidence_type: Option<&str>,
    server_verifies_documents: bool,
) -> Option<String> {
    if !server_verifies_documents {
        return None;
    }
    let (key, did) = (signing_key.as_ref()?, signing_did.as_ref()?);
    let venue = crate::chatsig::venue_for_target(channel, did).or_else(|| {
        tracing::debug!(
            channel,
            "no signable venue for this target — sending the event unsigned"
        );
        None
    })?;
    let mut doc = crate::chatsig::ChatDoc::coordination(did, event_id, &venue, event_type)
        .with_payload(payload);
    if let Some(ref_id) = ref_id {
        doc = doc.with_ref(ref_id);
    }
    if let Some(evidence_type) = evidence_type {
        doc = doc.with_evidence(evidence_type);
    }
    Some(doc.sign(key))
}

/// The content behind a piece of evidence: what `act-ctx` points at, and what
/// `act-ctx-h` hashes.
///
/// The RFC binds `act-ctx` to a content hash, so the helper needs the bytes —
/// a URL nobody fetched has no hash to sign over. Three answers, because
/// there are three real cases: the caller already holds the content, the
/// content is a URL worth fetching, or the reference is one nothing can fetch
/// (a `freeq:` capability URL) and travels as a link alone.
#[derive(Debug, Clone, Copy)]
pub enum Evidence<'a> {
    /// Content the caller holds. `reference` is what `act-ctx` carries;
    /// `content` is what `act-ctx-h` covers.
    Bytes {
        reference: &'a str,
        content: &'a [u8],
    },
    /// A URL the helper fetches and hashes. `act-ctx` is the URL itself. A
    /// fetch that fails sends the link with no hash rather than failing the
    /// send or inventing one.
    Url(&'a str),
    /// A reference with no fetchable content: link, no hash.
    Reference(&'a str),
}

impl Evidence<'_> {
    /// What rides as `act-ctx`, and the hash for `act-ctx-h` when there is
    /// content to hash.
    async fn reference_and_hash(&self) -> (Option<&str>, Option<String>) {
        match self {
            Evidence::Bytes { reference, content } => {
                (Some(*reference), Some(crate::act::ctx_hash(content)))
            }
            Evidence::Reference(r) => (Some(*r), None),
            Evidence::Url(url) => (Some(*url), fetch_and_hash(url).await),
        }
    }
}

/// Fetch a URL and hash what came back, or `None` when it cannot be read.
///
/// Guarded the way every other SDK fetch is: the host is resolved and checked
/// before the request, and the client is pinned to the addresses that passed,
/// so a name cannot be re-pointed between the check and the fetch.
async fn fetch_and_hash(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_string();
    let port = parsed
        .port()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    let addrs = match crate::ssrf::resolve_and_check(&host, port).await {
        Ok(addrs) => addrs,
        Err(e) => {
            tracing::warn!("evidence not hashed — {url} failed the address check: {e}");
            return None;
        }
    };
    let client =
        crate::ssrf::pinned_client(&host, &addrs, std::time::Duration::from_secs(10)).ok()?;
    match client
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
    {
        Ok(resp) => match resp.bytes().await {
            Ok(body) => Some(crate::act::ctx_hash(&body)),
            Err(e) => {
                tracing::warn!("evidence not hashed — {url} could not be read: {e}");
                None
            }
        },
        Err(e) => {
            tracing::warn!("evidence not hashed — {url} could not be fetched: {e}");
            None
        }
    }
}

// The five task helpers are kept, and each says once per process that it has
// been superseded. A warning, never an error: a bot that still calls them
// keeps working, and its operator learns what to call instead.
const CREATE_TASK_DEPRECATED: &str =
    "create_task is deprecated: build an offer with act_tags and send it with send_act";
const UPDATE_TASK_DEPRECATED: &str =
    "update_task is deprecated: build a progress step with act_tags and send it with send_act";
const COMPLETE_TASK_DEPRECATED: &str =
    "complete_task is deprecated: build a complete step with act_tags and send it with send_act";
const FAIL_TASK_DEPRECATED: &str =
    "fail_task is deprecated: build a fail step with act_tags and send it with send_act";
const ATTACH_EVIDENCE_DEPRECATED: &str =
    "attach_evidence is deprecated: build a progress step with act_tags and send it with send_act";

static CREATE_TASK_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static UPDATE_TASK_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static COMPLETE_TASK_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static FAIL_TASK_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static ATTACH_EVIDENCE_WARNED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Write `message` the first time this flag is raised. Returns whether it
/// wrote, which is how the once-ness is tested.
fn warn_deprecated_once(fired: &std::sync::atomic::AtomicBool, message: &str) -> bool {
    if fired.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    tracing::warn!("{message}");
    true
}

/// What a caller is told when a task event cannot be signed.
///
/// One sentence for all three causes — no key, no DID, no venue a verifier
/// could rebuild — because the answer is the same in each case and the
/// TypeScript SDK's `sendAct` already words it this way.
const ACT_UNSIGNABLE: &str = "a task event must be signed: authenticate, register a signing key, \
                              and address a channel or a DID";

/// How long a task event waits for the server's answer before its line is
/// sent anyway.
///
/// Fail-open on purpose: the companion is what a reader sees, so an accepted
/// step whose line never went out is invisible to everyone — a worse failure
/// than the rare late line beside a step that was refused.
const ACT_ANSWER_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);

/// Put a task event on the wire: the signed TAGMSG that *is* the event, then
/// the plain-text companion that renders it for people.
///
/// The same paired send the coordination emitter does, and for the same reason
/// — two documents, each signing its own id. The companion links back with
/// `+freeq.at/ref`, which is on chat's covered list; an `act-` name there would
/// sit outside every signature, because those belong to task messages alone.
/// It names the action, which for an opener is the opener itself.
///
/// Never falls back to unsigned: the refusal goes to the caller instead. The
/// outer `Result` is the wire's; the inner one is the caller's.
#[allow(clippy::too_many_arguments)]
async fn send_act_event<W: AsyncWrite + Unpin>(
    writer: &mut W,
    target: &str,
    event_id: &str,
    mut tags: std::collections::HashMap<String, String>,
    human_text: &str,
    signing_key: &Option<ed25519_dalek::SigningKey>,
    signing_did: &Option<String>,
    server_verifies_documents: bool,
    companion_mode: Companion,
) -> Result<Result<String>> {
    let (Some(key), Some(did)) = (signing_key, signing_did) else {
        return Ok(Err(anyhow::anyhow!(ACT_UNSIGNABLE)));
    };
    let Some(venue) = crate::chatsig::venue_for_target(target, did) else {
        return Ok(Err(anyhow::anyhow!(ACT_UNSIGNABLE)));
    };
    let sig = match crate::act::sign_act(
        tags.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        &venue,
        event_id,
        key,
    ) {
        Ok(sig) => sig,
        Err(e) => return Ok(Err(anyhow::Error::new(e))),
    };
    // The action this event is about: the one it names, or itself when it
    // names none — an opener's own id is the action's for the rest of its life.
    let task = tags
        .get("+freeq.at/act-id")
        .cloned()
        .unwrap_or_else(|| event_id.to_string());
    // Handed back so a deferred line can carry the same reference later.
    let joins = task.clone();
    tags.insert(
        crate::chatsig::EVENT_ID_TAG.to_string(),
        event_id.to_string(),
    );
    tags.insert(crate::sigtag::SIG_TAG.to_string(), sig);
    let tagmsg = crate::irc::Message {
        tags,
        prefix: None,
        command: "TAGMSG".to_string(),
        params: vec![target.to_string()],
    };
    writer.write_all(format!("{tagmsg}\r\n").as_bytes()).await?;

    // The companion is an ordinary message signing its own id, carrying only
    // the reference that joins it to the action. A caller who asked for no
    // line gets none: the event is already on the wire.
    if !human_text.is_empty() && companion_mode == Companion::Now {
        let mut companion = std::collections::HashMap::from([("+freeq.at/ref".to_string(), task)]);
        sign_outgoing(
            &mut companion,
            signing_key,
            signing_did,
            target,
            human_text,
            server_verifies_documents,
        );
        let privmsg = crate::irc::Message {
            tags: companion,
            prefix: None,
            command: "PRIVMSG".to_string(),
            params: vec![target.to_string(), human_text.to_string()],
        };
        writer
            .write_all(format!("{privmsg}\r\n").as_bytes())
            .await?;
    }
    Ok(Ok(joins))
}

/// A task event on the wire with its line still held back.
///
/// Kept by the read loop, which is the only place the answer arrives: the
/// sender's own echo of the event means it was accepted, and a `FAIL TAGMSG`
/// means it was not.
struct AwaitingAct {
    event_id: String,
    target: String,
    /// The action the held line references.
    joins: String,
    human_text: String,
    done: tokio::sync::oneshot::Sender<Result<()>>,
    deadline: tokio::time::Instant,
}

/// Whether a task event's companion line goes out with it, or waits for the
/// server's answer and is sent by the loop that hears it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Companion {
    Now,
    Deferred,
}

/// Whether this command is a task event whose line must wait for the answer.
///
/// Only when the session holds `echo-message`: without it the server sends no
/// echo, so there is nothing to wait for and today's behaviour stands. A
/// caller who asked for no line has nothing to hold back either.
fn defers_companion(cmd: &Command, caps_acked: &CapsAcked) -> bool {
    match cmd {
        Command::Act { human_text, .. } => {
            !human_text.is_empty() && caps_acked.lock().acked.contains("echo-message")
        }
        _ => false,
    }
}

/// Name the server a task is opened on as its referee: a task event naming
/// no task (`act-id`) opens one, and gets `act-home` set to
/// `did:web:<server_name>`, the name this connection was welcomed under, so
/// it is signed with the rest. A caller's own `act-home`, under either
/// spelling, stands; with no welcome yet nothing is added.
fn name_home(cmd: &mut Command, server_name: Option<&str>) {
    let (Command::Act { tags, .. }, Some(name)) = (cmd, server_name) else {
        return;
    };
    // Read as the signature reads them, under any of their spellings.
    let has = |field: &str| {
        tags.keys()
            .any(|name| crate::act::stripped_name(name) == field)
    };
    let opens = !has("act-id");
    let named = has("act-home");
    if opens && !named {
        tags.insert("+freeq.at/act-home".to_string(), format!("did:web:{name}"));
    }
}

/// Put a task event on the wire with its line held back, and return what is
/// now waiting for the server's answer.
///
/// `None` when there is nothing to wait for: a send that could not be signed
/// is refused here and its caller told, exactly as before.
async fn begin_act<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cmd: Command,
    signing_key: &Option<ed25519_dalek::SigningKey>,
    signing_did: &Option<String>,
    server_verifies_documents: bool,
) -> Result<Option<AwaitingAct>> {
    let Command::Act {
        target,
        event_id,
        tags,
        human_text,
        done,
    } = cmd
    else {
        return Ok(None);
    };
    match send_act_event(
        writer,
        &target,
        &event_id,
        tags,
        &human_text,
        signing_key,
        signing_did,
        server_verifies_documents,
        Companion::Deferred,
    )
    .await?
    {
        Ok(joins) => Ok(Some(AwaitingAct {
            event_id,
            target,
            joins,
            human_text,
            done,
            deadline: tokio::time::Instant::now() + ACT_ANSWER_WINDOW,
        })),
        Err(refusal) => {
            let _ = done.send(Err(refusal));
            Ok(None)
        }
    }
}

/// Settle a task event that was waiting: on acceptance its line goes out, on
/// refusal it never does, and either way its caller is told.
async fn finish_act<W: AsyncWrite + Unpin>(
    writer: &mut W,
    held: AwaitingAct,
    verdict: Result<()>,
    signing_key: &Option<ed25519_dalek::SigningKey>,
    signing_did: &Option<String>,
    server_verifies_documents: bool,
) -> Result<()> {
    if verdict.is_ok() {
        write_act_companion(
            writer,
            &held.target,
            &held.joins,
            &held.human_text,
            signing_key,
            signing_did,
            server_verifies_documents,
        )
        .await?;
    }
    let _ = held.done.send(verdict);
    Ok(())
}

/// Start the next task event queued behind the one that just settled.
///
/// Loops past any that cannot be signed, since those settle without waiting.
async fn next_act<W: AsyncWrite + Unpin>(
    writer: &mut W,
    queue: &mut std::collections::VecDeque<Command>,
    signing_key: &Option<ed25519_dalek::SigningKey>,
    signing_did: &Option<String>,
    server_verifies_documents: bool,
) -> Result<Option<AwaitingAct>> {
    while let Some(cmd) = queue.pop_front() {
        if let Some(waiting) = begin_act(
            writer,
            cmd,
            signing_key,
            signing_did,
            server_verifies_documents,
        )
        .await?
        {
            return Ok(Some(waiting));
        }
    }
    Ok(None)
}

/// Write the line that renders a task event, once the event is known to have
/// been accepted. `joins` is the action the line references, as
/// [`send_act_event`] handed it back.
async fn write_act_companion<W: AsyncWrite + Unpin>(
    writer: &mut W,
    target: &str,
    joins: &str,
    human_text: &str,
    signing_key: &Option<ed25519_dalek::SigningKey>,
    signing_did: &Option<String>,
    server_verifies_documents: bool,
) -> Result<()> {
    let mut tags =
        std::collections::HashMap::from([("+freeq.at/ref".to_string(), joins.to_string())]);
    sign_outgoing(
        &mut tags,
        signing_key,
        signing_did,
        target,
        human_text,
        server_verifies_documents,
    );
    let privmsg = crate::irc::Message {
        tags,
        prefix: None,
        command: "PRIVMSG".to_string(),
        params: vec![target.to_string(), human_text.to_string()],
    };
    writer
        .write_all(format!("{privmsg}\r\n").as_bytes())
        .await?;
    Ok(())
}

/// Execute a single IRC command on the wire.
///
/// If `signing_key` and `signing_did` are set **and** the server negotiated
/// [`MSGSIG_CAP`], a PRIVMSG gets a `+freeq.at/sig` tag and the event id it
/// covers.
async fn execute_command<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cmd: Command,
    signing_key: &Option<ed25519_dalek::SigningKey>,
    signing_did: &Option<String>,
    server_verifies_documents: bool,
) -> Result<()> {
    match cmd {
        Command::Join(channel) => {
            writer
                .write_all(format!("JOIN {channel}\r\n").as_bytes())
                .await?;
        }
        Command::Privmsg {
            target,
            text,
            mut tags,
        } => {
            sign_outgoing(
                &mut tags,
                signing_key,
                signing_did,
                &target,
                &text,
                server_verifies_documents,
            );
            if tags.is_empty() {
                writer
                    .write_all(format!("PRIVMSG {target} :{text}\r\n").as_bytes())
                    .await?;
            } else {
                let msg = crate::irc::Message {
                    tags,
                    prefix: None,
                    command: "PRIVMSG".to_string(),
                    params: vec![target, text],
                };
                writer.write_all(format!("{msg}\r\n").as_bytes()).await?;
            }
        }
        Command::SendMultiline {
            target,
            chunks,
            mut opener_tags,
        } => {
            // Mint a batch id with a random suffix; collision-free
            // within a single connection at one nanosecond + random id.
            let batch_id = format!(
                "ml{:x}{:x}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u32,
                rand::random::<u32>(),
            );
            // Reassemble the body per concat rules and sign it. The
            // signature rides on the BATCH opener — the server's
            // signature verification reads `+freeq.at/sig` from the
            // assembled message's tags (which are the opener tags
            // after multiline dispatch), so per-chunk sigs would not
            // verify against the canonical `{did}\0{target}\0{body}\0{ts}`.
            // The body the *server* will assemble — the bytes the document's
            // hash covers. Per-chunk signatures would cover something no
            // receiver ever holds.
            let mut body = String::new();
            for (i, chunk) in chunks.iter().enumerate() {
                if i > 0 && !chunk.concat {
                    body.push('\n');
                }
                body.push_str(&chunk.body);
            }
            sign_outgoing(
                &mut opener_tags,
                signing_key,
                signing_did,
                &target,
                &body,
                server_verifies_documents,
            );
            let opener_tags_str = if opener_tags.is_empty() {
                String::new()
            } else {
                let s = opener_tags
                    .iter()
                    .map(|(k, v)| {
                        if v.is_empty() {
                            k.clone()
                        } else {
                            format!("{k}={v}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(";");
                format!("@{s} ")
            };
            writer
                .write_all(
                    format!("{opener_tags_str}BATCH +{batch_id} draft/multiline {target}\r\n")
                        .as_bytes(),
                )
                .await?;
            // Per-chunk PRIVMSGs carry `batch=<id>` and, if applicable,
            // `draft/multiline-concat`. Sigs are on the opener, not here.
            for chunk in &chunks {
                let mut chunk_tags = format!("batch={batch_id}");
                if chunk.concat {
                    chunk_tags.push_str(";draft/multiline-concat");
                }
                writer
                    .write_all(
                        format!("@{chunk_tags} PRIVMSG {target} :{}\r\n", chunk.body).as_bytes(),
                    )
                    .await?;
            }
            writer
                .write_all(format!("BATCH -{batch_id}\r\n").as_bytes())
                .await?;
        }
        Command::Tagmsg { target, mut tags } => {
            sign_mutation_outgoing(
                &mut tags,
                signing_key,
                signing_did,
                &target,
                server_verifies_documents,
            );
            let msg = crate::irc::Message {
                tags,
                prefix: None,
                command: "TAGMSG".to_string(),
                params: vec![target],
            };
            writer.write_all(format!("{msg}\r\n").as_bytes()).await?;
        }
        Command::CoordinationEvent {
            channel,
            event_id,
            event_type,
            payload,
            ref_id,
            evidence_type,
            human_text,
        } => {
            let signature = sign_coordination_outgoing(
                signing_key,
                signing_did,
                &channel,
                &event_id,
                &event_type,
                &payload,
                ref_id.as_deref(),
                evidence_type.as_deref(),
                server_verifies_documents,
            );
            let Some(signature) = signature else {
                // Nothing here can be vouched for, so send what a pre-signing
                // client sent, verbatim: the server reads the id off `msgid`,
                // and the id the caller holds stays the id on file.
                let mut tags = format!(
                    "+freeq.at/event={event_type};msgid={event_id};+freeq.at/payload={payload}"
                );
                if let Some(ref rid) = ref_id {
                    tags.push_str(&format!(";+freeq.at/ref={rid}"));
                }
                if let Some(ref evidence) = evidence_type {
                    tags.push_str(&format!(";+freeq.at/evidence-type={evidence}"));
                }
                writer
                    .write_all(format!("@{tags} TAGMSG {channel}\r\n").as_bytes())
                    .await?;
                writer
                    .write_all(format!("@{tags} PRIVMSG {channel} :{human_text}\r\n").as_bytes())
                    .await?;
                return Ok(());
            };

            let mut tags = std::collections::HashMap::from([
                ("+freeq.at/event".to_string(), event_type),
                ("+freeq.at/payload".to_string(), payload),
            ]);
            if let Some(rid) = ref_id {
                tags.insert("+freeq.at/ref".to_string(), rid);
            }
            if let Some(evidence) = evidence_type {
                tags.insert("+freeq.at/evidence-type".to_string(), evidence);
            }
            let mut event_tags = tags.clone();
            event_tags.insert(crate::chatsig::EVENT_ID_TAG.to_string(), event_id.clone());
            event_tags.insert(crate::sigtag::SIG_TAG.to_string(), signature);
            let tagmsg = crate::irc::Message {
                tags: event_tags,
                prefix: None,
                command: "TAGMSG".to_string(),
                params: vec![channel.clone()],
            };
            writer.write_all(format!("{tagmsg}\r\n").as_bytes()).await?;

            // The companion is an ordinary message signing its own id. The
            // TAGMSG *is* the event — it carries the event id in a covered
            // field — and the companion is a rendering of it, so it carries
            // the event tags a reader draws a card from and nothing more.
            sign_outgoing(
                &mut tags,
                signing_key,
                signing_did,
                &channel,
                &human_text,
                server_verifies_documents,
            );
            let privmsg = crate::irc::Message {
                tags,
                prefix: None,
                command: "PRIVMSG".to_string(),
                params: vec![channel, human_text],
            };
            writer
                .write_all(format!("{privmsg}\r\n").as_bytes())
                .await?;
        }
        Command::Act {
            target,
            event_id,
            tags,
            human_text,
            done,
        } => {
            let sent = send_act_event(
                writer,
                &target,
                &event_id,
                tags,
                &human_text,
                signing_key,
                signing_did,
                server_verifies_documents,
                Companion::Now,
            )
            .await;
            // A refusal is the caller's answer, not the connection's problem:
            // the session stays up and the next send is unaffected. A write
            // that failed is the connection's problem, so it still propagates
            // — and dropping `done` unsent is what tells the caller so.
            match sent {
                Ok(refusal) => {
                    let _ = done.send(refusal.map(|_| ()));
                }
                Err(e) => return Err(e),
            }
        }
        Command::Raw(line) => {
            // Strip CRLF/NUL to prevent protocol injection via raw commands
            let safe: String = line
                .chars()
                .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
                .collect();
            tracing::debug!("[SDK] Raw command: {}", safe);
            writer.write_all(format!("{safe}\r\n").as_bytes()).await?;
            tracing::debug!("[SDK] Raw command sent OK");
        }
        // Answered by the read loop, never written.
        Command::TaskHistory { .. } => {}
        Command::Quit(msg) => {
            let quit_line = match msg {
                Some(m) => format!("QUIT :{m}\r\n"),
                None => "QUIT\r\n".to_string(),
            };
            writer.write_all(quit_line.as_bytes()).await?;
        }
    }
    Ok(())
}

async fn handle_cap_response<W: AsyncWrite + Unpin>(
    msg: &Message,
    signer: &Option<Arc<dyn ChallengeSigner>>,
    web_token: &Option<String>,
    writer: &mut W,
    sasl_in_progress: &mut bool,
    caps_acked: &CapsAcked,
) -> Result<()> {
    let subcmd = msg.params.get(1).map(|s| s.to_ascii_uppercase());
    match subcmd.as_deref() {
        Some("LS") => {
            let caps_str = msg.params.last().map(|s| s.as_str()).unwrap_or("");
            // Capture the peer's advertised draft/multiline policy so sends
            // respect its actual limits instead of assuming freeq's defaults.
            if let Some(policy) = parse_multiline_cap(caps_str) {
                caps_acked.lock().multiline_policy = Some(policy);
            }
            let mut req_caps = Vec::new();
            if caps_str.contains("message-tags") {
                req_caps.push("message-tags");
            }
            for cap in &[
                "server-time",
                "batch",
                "echo-message",
                "away-notify",
                "account-notify",
                "account-tag",
                "extended-join",
                "draft/chathistory",
                "draft/multiline",
                "draft/read-marker",
                // Task events are delivered only to a session that asked for
                // them, so a consumer rendering task cards has to ask.
                ACT_CAP,
                // Requested rather than merely read off the LS line: the ACK
                // is the server's own confirmation that it verifies chat
                // documents, and signing is gated on it (see `MSGSIG_CAP`).
                MSGSIG_CAP,
            ] {
                if caps_str.contains(cap) {
                    req_caps.push(cap);
                }
            }
            if caps_str.contains("sasl") && (signer.is_some() || web_token.is_some()) {
                req_caps.push("sasl");
            }
            if req_caps.is_empty() {
                // eprintln!("  No caps to request, sending CAP END");
                writer.write_all(b"CAP END\r\n").await?;
            } else {
                // eprintln!("  Requesting: {}", req_caps.join(" "));
                let req = format!("CAP REQ :{}\r\n", req_caps.join(" "));
                writer.write_all(req.as_bytes()).await?;
            }
        }
        Some("ACK") => {
            let caps = msg.params.last().map(|s| s.as_str()).unwrap_or("");
            // Record which caps the server ACKed so `ClientHandle::privmsg`
            // can route `\n`-bearing text to a draft/multiline BATCH.
            {
                let mut state = caps_acked.lock();
                for cap in caps.split_whitespace() {
                    state.acked.insert(cap.to_string());
                }
            }
            if caps.contains("sasl") {
                *sasl_in_progress = true;
                // Both web-token and ATPROTO-CHALLENGE use the same SASL mechanism;
                // the method field in the JSON payload distinguishes them.
                writer
                    .write_all(b"AUTHENTICATE ATPROTO-CHALLENGE\r\n")
                    .await?;
            } else {
                writer.write_all(b"CAP END\r\n").await?;
            }
        }
        Some("NAK") => {
            // eprintln!("  Capabilities rejected, sending CAP END");
            writer.write_all(b"CAP END\r\n").await?;
        }
        _ => {}
    }
    Ok(())
}

/// Parse a `draft/multiline=max-bytes=N,max-lines=M` token out of a CAP LS
/// value into `(max_bytes, max_lines)`. Unspecified fields fall back to the
/// built-in defaults. Returns `None` if the cap isn't advertised with params
/// (bare `draft/multiline`), leaving the caller on its defaults.
fn parse_multiline_cap(caps_str: &str) -> Option<(usize, usize)> {
    let value = caps_str
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("draft/multiline="))?;
    let mut max_bytes = MULTILINE_MAX_BYTES;
    let mut max_lines = MULTILINE_MAX_LINES;
    for kv in value.split(',') {
        let mut it = kv.splitn(2, '=');
        match (it.next(), it.next().and_then(|n| n.parse::<usize>().ok())) {
            (Some("max-bytes"), Some(n)) => max_bytes = n,
            (Some("max-lines"), Some(n)) => max_lines = n,
            _ => {}
        }
    }
    Some((max_bytes, max_lines))
}

/// The `AUTHENTICATE` line for an encoded SASL response, however long, or
/// why it cannot be sent: the server takes none over `MAX_SASL_RESPONSE_LEN`.
fn sasl_response_line(encoded: &str) -> Result<String> {
    if encoded.len() > auth::MAX_SASL_RESPONSE_LEN {
        anyhow::bail!(
            "SASL response is {} bytes, over the {} the server accepts",
            encoded.len(),
            auth::MAX_SASL_RESPONSE_LEN
        );
    }
    Ok(format!("AUTHENTICATE {encoded}\r\n"))
}

/// Answer the server's challenge with the encoded response, or, when the
/// response could not be made, abort the exchange with `AUTHENTICATE *`
/// (logged with why): the server then answers `FAIL AUTHENTICATE ABORTED`,
/// which ends the sign-in as a final refusal, since the same failure would
/// repeat on every connect. Only a failed write is an error.
async fn write_sasl_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    encoded: Result<String>,
) -> Result<()> {
    let line = match encoded.and_then(|e| sasl_response_line(&e)) {
        Ok(line) => line,
        Err(e) => {
            tracing::warn!(error = %e, "Cannot make the SASL response; aborting the sign-in");
            "AUTHENTICATE *\r\n".to_string()
        }
    };
    writer.write_all(line.as_bytes()).await?;
    Ok(())
}

async fn handle_authenticate_challenge<W: AsyncWrite + Unpin>(
    msg: &Message,
    signer: &dyn ChallengeSigner,
    owner_did: Option<&str>,
    writer: &mut W,
) -> Result<()> {
    let encoded_challenge = msg.params.first().map(|s| s.as_str()).unwrap_or("");
    // Decode the challenge to raw bytes (these are what we sign), sign them
    // and encode the response. A failure at any step aborts the exchange.
    let encoded = auth::decode_challenge_bytes(encoded_challenge)
        .and_then(|challenge_bytes| signer.respond(&challenge_bytes))
        .map(|mut response| {
            response.owner_did = owner_did.map(str::to_string);
            auth::encode_response(&response)
        });
    write_sasl_response(writer, encoded).await
}

// ── Reconnect helper ──

/// Configuration for automatic reconnection.
#[derive(Debug, Clone)]
pub struct ReconnectConfig {
    /// Initial delay before first reconnect attempt.
    pub initial_delay: std::time::Duration,
    /// Maximum delay between reconnect attempts.
    pub max_delay: std::time::Duration,
    /// Multiplier for exponential backoff.
    pub backoff_factor: f64,
    /// Channels to rejoin after reconnecting.
    pub channels: Vec<String>,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            initial_delay: std::time::Duration::from_secs(2),
            max_delay: std::time::Duration::from_secs(30),
            backoff_factor: 2.0,
            channels: Vec::new(),
        }
    }
}

impl ReconnectConfig {
    /// The wait that follows a wait of `delay`: `delay` times
    /// `backoff_factor`, plus a random jitter below a quarter of `delay`,
    /// and never more than `max_delay`.
    ///
    /// `run_with_reconnect` waits `initial_delay` first and works out every
    /// later wait with this. A client that runs its own reconnect loop calls
    /// it too, so that it follows the same schedule (with the defaults:
    /// 2 s, then 4 to 4.5 s, 8 to 10 s and 16 to 23 s, then 30 s each time).
    pub fn next_delay(&self, delay: std::time::Duration) -> std::time::Duration {
        let jitter = rand_jitter(delay.as_millis() as u64 / 4);
        std::time::Duration::from_millis(
            ((delay.as_millis() as f64 * self.backoff_factor) as u64 + jitter)
                .min(self.max_delay.as_millis() as u64),
        )
    }
}

/// Run an event loop with automatic reconnection.
///
/// The `handler` is called for each event. When disconnected, the loop
/// reconnects on `ReconnectConfig`'s growing wait (`next_delay`), which
/// starts again at `initial_delay` once the server has let the client in,
/// and rejoins configured channels. A handler that returns `Err` is logged
/// and the loop carries on.
///
/// Returns `Err` with the [`Refusal`] when the server refuses the signing
/// key or the sign-in for good (`Refusal::SigningKey`, `Refusal::Final`), as
/// [`wait_for_registration`] does, whose text is the server's sentence: the
/// same credentials will never get in, so it does not reconnect. A
/// server that cannot check the client just now (`AuthFailedRetry`) is
/// tried again on the same growing wait.
///
/// # Example
///
/// ```rust,no_run
/// use freeq_sdk::client::{ConnectConfig, ReconnectConfig, run_with_reconnect};
///
/// # async fn example() -> anyhow::Result<()> {
/// let config = ConnectConfig { /* ... */ ..Default::default() };
/// let reconnect = ReconnectConfig {
///     channels: vec!["#bots".into()],
///     ..Default::default()
/// };
///
/// run_with_reconnect(config, None, reconnect, |handle, event| {
///     Box::pin(async move {
///         // handle event
///         Ok(())
///     })
/// }).await
/// # }
/// ```
pub async fn run_with_reconnect<F>(
    config: ConnectConfig,
    signer: Option<Arc<dyn ChallengeSigner>>,
    reconnect_config: ReconnectConfig,
    handler: F,
) -> Result<()>
where
    F: Fn(
            ClientHandle,
            Event,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>
        + Send
        + Sync,
{
    let mut delay = reconnect_config.initial_delay;
    let mut consecutive_failures = 0u32;

    loop {
        // Connect
        let conn = match establish_connection(&config).await {
            Ok(c) => {
                consecutive_failures = 0;
                c
            }
            Err(e) => {
                consecutive_failures += 1;
                tracing::warn!(
                    error = %e,
                    attempt = consecutive_failures,
                    delay_secs = delay.as_secs(),
                    "Connection failed, retrying"
                );
                tokio::time::sleep(delay).await;
                delay = reconnect_config.next_delay(delay);
                continue;
            }
        };

        let (handle, mut events) = connect_with_stream(conn, config.clone(), signer.clone());

        // Event loop
        let mut disconnected = false;
        // The server's refusal of the key or the sign-in; it comes in the
        // event before the drop, and ends this function.
        let mut refused: Option<Refusal> = None;
        while let Some(event) = events.recv().await {
            // Join configured channels once registered with the server.
            // (JOINs sent before registration are silently dropped by IRC servers.)
            if matches!(&event, Event::Registered { .. }) {
                // Let in: the wait starts again from the beginning.
                delay = reconnect_config.initial_delay;
                for ch in &reconnect_config.channels {
                    let _ = handle.join(ch).await;
                }
            }
            match &event {
                Event::SigningKeyRefused { reason } => {
                    refused = Some(Refusal::SigningKey(reason.clone()));
                }
                Event::AuthFailed { reason } => refused = Some(Refusal::Final(reason.clone())),
                _ => {}
            }
            if matches!(&event, Event::Disconnected { .. }) {
                disconnected = true;
            }
            if let Err(e) = handler(handle.clone(), event).await {
                tracing::error!(error = %e, "Handler error");
                // Non-fatal: continue processing
            }
            if disconnected {
                break;
            }
        }
        if let Some(refusal) = refused {
            return Err(refusal.into());
        }

        tracing::info!(delay_secs = delay.as_secs(), "Disconnected, will reconnect");
        tokio::time::sleep(delay).await;
        delay = reconnect_config.next_delay(delay);
    }
}

/// Simple jitter: random value 0..max using thread_rng.
fn rand_jitter(max: u64) -> u64 {
    if max == 0 {
        return 0;
    }
    rand::random::<u64>() % max
}

/// Wait on a connection's events until the server has let it in, and return
/// the nick it registered under. The server's verdict comes back as the
/// [`Refusal`] it carries, as the error, whose text is the server's sentence:
/// a final refusal, a refused signing key or a try-again. A drop first, an
/// event stream that ends, or `timeout` passing is a plain error. The
/// timeout bounds the whole wait, so events that keep arriving cannot hold
/// it open. For a program that connects once; `run_with_reconnect` does its
/// own waiting.
pub async fn wait_for_registration(
    events: &mut mpsc::Receiver<Event>,
    timeout: std::time::Duration,
) -> Result<String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let event = match tokio::time::timeout_at(deadline, events.recv()).await {
            Ok(Some(event)) => event,
            Ok(None) => anyhow::bail!("connection closed during registration"),
            Err(_) => anyhow::bail!("registration timeout"),
        };
        match event {
            Event::Registered { nick } => return Ok(nick),
            Event::AuthFailed { reason } => return Err(Refusal::Final(reason).into()),
            Event::SigningKeyRefused { reason } => return Err(Refusal::SigningKey(reason).into()),
            Event::AuthFailedRetry { reason } => return Err(Refusal::TryAgain(reason).into()),
            Event::Disconnected { reason } => {
                anyhow::bail!("disconnected during registration: {reason}")
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod registration_wait_tests {
    use super::*;
    use std::time::Duration;

    async fn waited(events: Vec<Event>) -> Result<String> {
        let (tx, mut rx) = mpsc::channel(16);
        for event in events {
            tx.send(event).await.unwrap();
        }
        wait_for_registration(&mut rx, Duration::from_millis(500)).await
    }

    #[tokio::test]
    async fn the_nick_once_registered_whatever_comes_first() {
        let nick = waited(vec![
            Event::Connected,
            Event::Authenticated {
                did: "did:key:zfoo".into(),
            },
            Event::ServerNotice {
                text: "hello".into(),
            },
            Event::Registered {
                nick: "tbot".into(),
            },
        ])
        .await
        .unwrap();
        assert_eq!(nick, "tbot");
    }

    /// Each verdict is its Refusal, with the server's sentence as its text.
    #[tokio::test]
    async fn each_verdict_is_its_refusal_with_the_sentence() {
        let words = "Not authorized to connect to this server";
        for (event, want) in [
            (
                Event::AuthFailed {
                    reason: words.into(),
                },
                Refusal::Final(words.into()),
            ),
            (
                Event::SigningKeyRefused {
                    reason: words.into(),
                },
                Refusal::SigningKey(words.into()),
            ),
            (
                Event::AuthFailedRetry {
                    reason: words.into(),
                },
                Refusal::TryAgain(words.into()),
            ),
        ] {
            let err = waited(vec![
                event,
                Event::Disconnected {
                    reason: words.into(),
                },
            ])
            .await
            .unwrap_err();
            assert_eq!(err.downcast_ref::<Refusal>(), Some(&want));
            assert_eq!(err.to_string(), words);
        }
    }

    #[tokio::test]
    async fn a_drop_before_registration_is_a_plain_error_with_its_reason() {
        let err = waited(vec![Event::Disconnected {
            reason: "EOF".into(),
        }])
        .await
        .unwrap_err();
        assert!(err.downcast_ref::<Refusal>().is_none());
        assert_eq!(err.to_string(), "disconnected during registration: EOF");
    }

    #[tokio::test]
    async fn an_event_stream_that_ends_is_a_plain_error() {
        let (tx, mut rx) = mpsc::channel::<Event>(1);
        drop(tx);
        let err = wait_for_registration(&mut rx, Duration::from_millis(500))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "connection closed during registration");
    }

    /// The deadline bounds the whole wait: events that keep coming do not
    /// hold it open.
    #[tokio::test]
    async fn the_deadline_holds_while_other_events_keep_coming() {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move {
            while tx.send(Event::Connected).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        let start = std::time::Instant::now();
        let err = wait_for_registration(&mut rx, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "registration timeout");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
    }
}

#[cfg(test)]
mod refusal_reconnect_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    /// A listener that answers each connection, once the client has sent its
    /// NICK, with `line`, and records when each connection arrived.
    async fn refusing_server(
        line: &'static str,
    ) -> (String, mpsc::UnboundedReceiver<tokio::time::Instant>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let _ = tx.send(tokio::time::Instant::now());
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut lines = BufReader::new(r).lines();
                    while let Ok(Some(l)) = lines.next_line().await {
                        if l.starts_with("NICK ") {
                            let _ = w.write_all(format!("{line}\r\n").as_bytes()).await;
                        }
                    }
                });
            }
        });
        (addr, rx)
    }

    fn config_for(addr: &str) -> ConnectConfig {
        ConnectConfig {
            server_addr: addr.to_string(),
            nick: "tester".to_string(),
            user: "tester".to_string(),
            realname: "Test".to_string(),
            ..Default::default()
        }
    }

    /// A final refusal ends `run_with_reconnect` with its Refusal, whose text
    /// is the server's sentence, after one connection.
    #[tokio::test]
    async fn a_final_refusal_returns_the_sentence_after_one_connection() {
        let (addr, mut arrivals) =
            refusing_server(":srv FAIL AUTHENTICATE NOT_ALLOWED :Not allowed here.").await;
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            run_with_reconnect(
                config_for(&addr),
                None,
                ReconnectConfig::default(),
                |_, _| Box::pin(async { Ok(()) }),
            ),
        )
        .await
        .expect("it returns");
        let err = result.unwrap_err();
        assert_eq!(
            err.downcast_ref::<Refusal>(),
            Some(&Refusal::Final("Not allowed here.".into()))
        );
        assert_eq!(err.to_string(), "Not allowed here.");
        assert!(arrivals.try_recv().is_ok());
        assert!(arrivals.try_recv().is_err(), "one connection");
    }

    /// A refused key ends it the same way.
    #[tokio::test]
    async fn a_refused_key_returns_the_sentence_after_one_connection() {
        let (addr, mut arrivals) =
            refusing_server(":srv FAIL MSGSIG KEY_RETIRED :Signed out elsewhere.").await;
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            run_with_reconnect(
                config_for(&addr),
                None,
                ReconnectConfig::default(),
                |_, _| Box::pin(async { Ok(()) }),
            ),
        )
        .await
        .expect("it returns");
        let err = result.unwrap_err();
        assert_eq!(
            err.downcast_ref::<Refusal>(),
            Some(&Refusal::SigningKey("Signed out elsewhere.".into()))
        );
        assert_eq!(err.to_string(), "Signed out elsewhere.");
        assert!(arrivals.try_recv().is_ok());
        assert!(arrivals.try_recv().is_err(), "one connection");
    }

    /// A try-again is tried again, on the growing wait: the second and third
    /// connections come no sooner than 2 s and 4 s after the refusals.
    #[tokio::test]
    async fn a_try_again_reconnects_on_the_growing_wait() {
        let (addr, mut arrivals) =
            refusing_server(":srv FAIL AUTHENTICATE TEMPORARILY_UNAVAILABLE :Not just now.").await;
        let events: Arc<parking_lot::Mutex<Vec<String>>> = Arc::default();
        let seen = events.clone();
        let running = tokio::spawn(run_with_reconnect(
            config_for(&addr),
            None,
            ReconnectConfig::default(),
            move |_, event| {
                if let Event::AuthFailedRetry { reason } = &event {
                    seen.lock().push(reason.clone());
                }
                Box::pin(async { Ok(()) })
            },
        ));
        let mut at = Vec::new();
        for _ in 0..3 {
            at.push(
                tokio::time::timeout(std::time::Duration::from_secs(15), arrivals.recv())
                    .await
                    .expect("a connection")
                    .unwrap(),
            );
        }
        running.abort();
        assert!(
            at[1] - at[0] >= std::time::Duration::from_secs(2),
            "{:?}",
            at[1] - at[0]
        );
        assert!(
            at[2] - at[1] >= std::time::Duration::from_secs(4),
            "{:?}",
            at[2] - at[1]
        );
        assert!(events.lock().len() >= 2);
        assert!(events.lock().iter().all(|r| r == "Not just now."));
    }

    /// Each verdict reaches the app as its event and then the drop, both with
    /// the server's sentence, and the client closes its side.
    #[tokio::test]
    async fn each_verdict_is_its_event_then_the_drop_then_the_end() {
        for (line, want) in [
            (":srv FAIL AUTHENTICATE NOT_ALLOWED :w", "AuthFailed w"),
            (":srv FAIL * AGENT_REVOKED :w", "AuthFailed w"),
            (
                ":srv FAIL AUTHENTICATE TEMPORARILY_UNAVAILABLE :w",
                "AuthFailedRetry w",
            ),
            (":srv FAIL MSGSIG KEY_EXPIRED :w", "SigningKeyRefused w"),
        ] {
            let (addr, _arrivals) = refusing_server(line).await;
            let conn = establish_connection(&config_for(&addr)).await.unwrap();
            let (_handle, mut events) = connect_with_stream(conn, config_for(&addr), None);
            let seen = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let mut seen = Vec::new();
                while let Some(ev) = events.recv().await {
                    match ev {
                        Event::AuthFailed { reason } => seen.push(format!("AuthFailed {reason}")),
                        Event::AuthFailedRetry { reason } => {
                            seen.push(format!("AuthFailedRetry {reason}"))
                        }
                        Event::SigningKeyRefused { reason } => {
                            seen.push(format!("SigningKeyRefused {reason}"))
                        }
                        Event::Disconnected { reason } => {
                            seen.push(format!("Disconnected {reason}"))
                        }
                        _ => {}
                    }
                }
                seen
            })
            .await
            .expect("the events end: the client has closed the connection");
            assert_eq!(
                seen,
                vec![want.to_string(), "Disconnected w".to_string()],
                "{line}"
            );
        }
    }
}

#[cfg(test)]
mod reconnect_delay_tests {
    use super::*;
    use std::time::Duration;

    /// The default schedule: each wait doubles, with a jitter below a
    /// quarter of the wait before it, and stops at the cap.
    #[test]
    fn next_delay_doubles_within_its_jitter_and_stops_at_the_cap() {
        let config = ReconnectConfig::default();
        for _ in 0..500 {
            let next = config.next_delay(Duration::from_secs(2));
            assert!(next >= Duration::from_secs(4), "{next:?}");
            assert!(next < Duration::from_millis(4500), "{next:?}");
            let next = config.next_delay(Duration::from_secs(8));
            assert!(next >= Duration::from_secs(16), "{next:?}");
            assert!(next < Duration::from_secs(18), "{next:?}");
            // 20 s doubled, with any jitter, is past the cap.
            assert_eq!(
                config.next_delay(Duration::from_secs(20)),
                Duration::from_secs(30)
            );
            assert_eq!(
                config.next_delay(Duration::from_secs(30)),
                Duration::from_secs(30)
            );
        }
    }

    /// The factor and the cap come from the config; a zero wait has no jitter.
    #[test]
    fn next_delay_follows_its_config() {
        let config = ReconnectConfig {
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(5),
            backoff_factor: 3.0,
            channels: Vec::new(),
        };
        for _ in 0..500 {
            let next = config.next_delay(Duration::from_secs(1));
            assert!(next >= Duration::from_secs(3), "{next:?}");
            assert!(next < Duration::from_millis(3250), "{next:?}");
            assert_eq!(
                config.next_delay(Duration::from_secs(2)),
                Duration::from_secs(5)
            );
        }
        assert_eq!(config.next_delay(Duration::ZERO), Duration::ZERO);
    }
}

#[cfg(test)]
mod sasl_write_tests {
    use super::*;
    use auth::MAX_SASL_RESPONSE_LEN;

    async fn lines(encoded: &str) -> Vec<String> {
        let mut buf: Vec<u8> = Vec::new();
        write_sasl_response(&mut buf, Ok(encoded.to_string()))
            .await
            .unwrap();
        String::from_utf8(buf)
            .unwrap()
            .split("\r\n")
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// A server that predates chunk reassembly still takes one long line.
    #[tokio::test]
    async fn a_response_of_any_length_goes_out_as_one_line() {
        for len in [3, 400, 412, 1200] {
            let payload = "x".repeat(len);
            assert_eq!(
                lines(&payload).await,
                vec![format!("AUTHENTICATE {payload}")]
            );
        }
    }

    /// A response the server would not take is not sent: the exchange is
    /// aborted, and the server's answer to that ends the sign-in.
    #[tokio::test]
    async fn a_response_the_server_will_not_accept_aborts_the_exchange() {
        let long = "w".repeat(MAX_SASL_RESPONSE_LEN + 1);
        assert_eq!(lines(&long).await, vec!["AUTHENTICATE *".to_string()]);
    }

    /// A response that could not be made at all aborts the exchange too; only
    /// a failed write is an error.
    #[tokio::test]
    async fn a_response_that_could_not_be_made_aborts_the_exchange() {
        let mut buf: Vec<u8> = Vec::new();
        write_sasl_response(&mut buf, Err(anyhow::anyhow!("the signer failed")))
            .await
            .unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "AUTHENTICATE *\r\n");
    }

    /// A challenge that cannot be decoded is answered the same way.
    #[tokio::test]
    async fn a_challenge_that_cannot_be_decoded_aborts_the_exchange() {
        let key = crate::crypto::PrivateKey::generate_ed25519();
        let signer = auth::KeySigner::new(format!("did:key:{}", key.public_key_multibase()), key);
        let msg = Message::new("AUTHENTICATE", vec!["not base64!"]);
        let mut out: Vec<u8> = Vec::new();
        handle_authenticate_challenge(&msg, &signer, None, &mut out)
            .await
            .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "AUTHENTICATE *\r\n");
    }
}

#[cfg(test)]
mod sasl_response_tests {
    use super::*;
    use base64::Engine;

    async fn response_naming(owner: Option<&str>) -> serde_json::Value {
        let key = crate::crypto::PrivateKey::generate_ed25519();
        let signer = auth::KeySigner::new(format!("did:key:{}", key.public_key_multibase()), key);
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"challenge");
        let msg = Message::new("AUTHENTICATE", vec![&challenge]);
        let mut out: Vec<u8> = Vec::new();
        handle_authenticate_challenge(&msg, &signer, owner, &mut out)
            .await
            .unwrap();
        let line = String::from_utf8(out).unwrap();
        let encoded = line.trim_end().strip_prefix("AUTHENTICATE ").unwrap();
        serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn the_response_names_the_owner_it_was_given() {
        let payload = response_naming(Some("did:plc:owner")).await;
        assert_eq!(payload["owner_did"], "did:plc:owner");
    }

    #[tokio::test]
    async fn the_response_carries_no_owner_field_when_none_was_given() {
        let payload = response_naming(None).await;
        assert!(payload.get("owner_did").is_none());
    }
}

#[cfg(test)]
mod multiline_tests {
    use super::*;

    /// Reassemble one batch's chunks per the wire concat rules (mirrors
    /// `dispatch_assembled_multiline`): a non-concat chunk after the first
    /// joins with `\n`, a concat chunk joins with nothing.
    fn reassemble(chunks: &[MultilineChunk]) -> String {
        let mut out = String::new();
        for (i, c) in chunks.iter().enumerate() {
            if i > 0 && !c.concat {
                out.push('\n');
            }
            out.push_str(&c.body);
        }
        out
    }

    #[test]
    fn short_multiline_is_byte_identical_and_never_splits_lines() {
        let text = "alpha\nbeta\ngamma";
        let chunks = chunk_multiline_body(text, MULTILINE_PER_CHUNK_BYTES);
        assert_eq!(chunks.len(), 3);
        assert!(chunks.iter().all(|c| !c.concat));
        assert_eq!(reassemble(&chunks), text);
    }

    #[test]
    fn blank_source_lines_survive_as_empty_chunks() {
        let text = "a\n\nb\n"; // trailing newline => empty final line
        let chunks = chunk_multiline_body(text, MULTILINE_PER_CHUNK_BYTES);
        // "a", "", "b", "" — every one a non-concat chunk.
        assert_eq!(chunks.len(), 4);
        assert!(chunks.iter().all(|c| !c.concat));
        assert_eq!(chunks[1].body, "");
        assert_eq!(chunks[3].body, "");
        assert_eq!(reassemble(&chunks), text);
    }

    #[test]
    fn long_line_hard_splits_into_concat_continuations() {
        let line = "x".repeat(20_000);
        let chunks = chunk_multiline_body(&line, MULTILINE_PER_CHUNK_BYTES);
        assert!(chunks.len() > 1);
        assert!(!chunks[0].concat, "first chunk opens the line");
        assert!(
            chunks[1..].iter().all(|c| c.concat),
            "rest are continuations"
        );
        assert!(
            chunks
                .iter()
                .all(|c| c.body.len() <= MULTILINE_PER_CHUNK_BYTES)
        );
        assert_eq!(reassemble(&chunks), line);
    }

    #[test]
    fn mixed_short_and_long_lines_round_trip() {
        let text = format!("head\n{}\ntail\n\nfoot", "y".repeat(15_000));
        let chunks = chunk_multiline_body(&text, MULTILINE_PER_CHUNK_BYTES);
        assert_eq!(reassemble(&chunks), text);
    }

    #[test]
    fn splits_only_on_utf8_char_boundaries() {
        // Budget of 3 bytes against a 2-byte-per-char string: each chunk must
        // land on a char boundary (no panic, no mojibake on reassembly).
        let text = "é".repeat(10); // 2 bytes each => 20 bytes
        let chunks = chunk_multiline_body(&text, 3);
        assert!(chunks.iter().all(|c| c.body.chars().all(|ch| ch == 'é')));
        assert_eq!(reassemble(&chunks), text);
    }

    #[test]
    fn single_char_wider_than_budget_still_makes_progress() {
        // A 3-byte char against a 1-byte budget must not loop forever; it
        // takes the whole char.
        let text = "€€"; // 3 bytes each
        let chunks = chunk_multiline_body(text, 1);
        assert_eq!(chunks.len(), 2);
        assert_eq!(reassemble(&chunks), text);
    }

    #[test]
    fn grouping_keeps_one_batch_under_policy() {
        let chunks = chunk_multiline_body("a\nb\nc", MULTILINE_PER_CHUNK_BYTES);
        let groups = group_chunks_into_batches(chunks, MULTILINE_MAX_LINES, MULTILINE_MAX_BYTES);
        assert_eq!(groups.len(), 1);
    }

    #[test]
    fn grouping_splits_when_over_max_lines() {
        // 250 single-char lines against a max of 100 lines/batch => 3 batches.
        let text = (0..250).map(|_| "z").collect::<Vec<_>>().join("\n");
        let chunks = chunk_multiline_body(&text, MULTILINE_PER_CHUNK_BYTES);
        let groups = group_chunks_into_batches(chunks, MULTILINE_MAX_LINES, MULTILINE_MAX_BYTES);
        assert_eq!(groups.len(), 3);
        assert!(groups.iter().all(|g| g.len() <= MULTILINE_MAX_LINES));
        // Every batch opens on a non-concat chunk (boundary never severs a line).
        assert!(groups.iter().all(|g| !g[0].concat));
    }

    #[test]
    fn grouping_never_severs_a_hard_split_line() {
        // One line long enough to exceed max-bytes on its own: its concat
        // continuation chunks must all stay in the SAME batch as the opener.
        let text = "w".repeat(MULTILINE_MAX_BYTES + 5_000);
        let chunks = chunk_multiline_body(&text, MULTILINE_PER_CHUNK_BYTES);
        let groups = group_chunks_into_batches(chunks, MULTILINE_MAX_LINES, MULTILINE_MAX_BYTES);
        // A concat chunk is never the first in a batch.
        assert!(groups.iter().all(|g| !g[0].concat));
    }

    #[test]
    fn parses_advertised_multiline_policy() {
        let ls = "server-time batch draft/multiline=max-bytes=12000,max-lines=42 sasl";
        assert_eq!(parse_multiline_cap(ls), Some((12000, 42)));
    }

    #[test]
    fn bare_multiline_cap_yields_no_override() {
        // No params advertised => caller stays on its defaults.
        assert_eq!(parse_multiline_cap("batch draft/multiline sasl"), None);
        assert_eq!(parse_multiline_cap("server-time batch sasl"), None);
    }

    #[test]
    fn partial_multiline_policy_falls_back_per_field() {
        // Only max-lines advertised => max-bytes keeps the built-in default.
        assert_eq!(
            parse_multiline_cap("draft/multiline=max-lines=7"),
            Some((MULTILINE_MAX_BYTES, 7))
        );
    }

    /// Assemble per concat rules — concat=true joins with no separator,
    /// concat=false joins with `\n`. The first chunk's `concat` is
    /// irrelevant (no predecessor).
    #[tokio::test]
    async fn assemble_no_concat_joins_with_newline() {
        let (tx, mut rx) = mpsc::channel(8);
        let batch = InboundMultilineBatch {
            target: "#room".to_string(),
            from: "bob".to_string(),
            opener_tags: std::collections::HashMap::new(),
            lines: vec![
                MultilineChunk {
                    body: "hello".into(),
                    concat: false,
                },
                MultilineChunk {
                    body: "world".into(),
                    concat: false,
                },
                MultilineChunk {
                    body: "foo".into(),
                    concat: false,
                },
            ],
            parent_batch_id: None,
        };
        dispatch_assembled_multiline(
            &tx,
            batch,
            None,
            None,
            &DidMaps::default(),
            None,
            &mut DeferredBatches::new(),
        )
        .await;
        match rx.recv().await.unwrap() {
            Event::Message {
                from, target, text, ..
            } => {
                assert_eq!(from, "bob");
                assert_eq!(target, "#room");
                assert_eq!(text, "hello\nworld\nfoo");
            }
            other => panic!("expected Message, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn assemble_concat_joins_without_separator() {
        let (tx, mut rx) = mpsc::channel(8);
        let batch = InboundMultilineBatch {
            target: "#room".to_string(),
            from: "bob".to_string(),
            opener_tags: std::collections::HashMap::new(),
            lines: vec![
                MultilineChunk {
                    body: "alpha".into(),
                    concat: false,
                },
                MultilineChunk {
                    body: "beta".into(),
                    concat: true,
                },
                MultilineChunk {
                    body: "gamma".into(),
                    concat: false,
                },
            ],
            parent_batch_id: None,
        };
        dispatch_assembled_multiline(
            &tx,
            batch,
            None,
            None,
            &DidMaps::default(),
            None,
            &mut DeferredBatches::new(),
        )
        .await;
        match rx.recv().await.unwrap() {
            Event::Message { text, .. } => assert_eq!(text, "alphabeta\ngamma"),
            other => panic!("expected Message, got {other:?}"),
        }
    }

    /// Opener tags carry through to the assembled Message — receivers
    /// see msgid, time, etc. on the one synthetic event, not on the
    /// individual chunks.
    #[tokio::test]
    async fn assemble_threads_opener_tags() {
        let (tx, mut rx) = mpsc::channel(8);
        let mut opener_tags = std::collections::HashMap::new();
        opener_tags.insert("msgid".to_string(), "01XYZ".to_string());
        opener_tags.insert("time".to_string(), "2026-05-29T17:00:00.000Z".to_string());
        opener_tags.insert("+freeq.at/payload".to_string(), "{}".to_string());
        let batch = InboundMultilineBatch {
            target: "#room".to_string(),
            from: "bob".to_string(),
            opener_tags,
            lines: vec![
                MultilineChunk {
                    body: "x".into(),
                    concat: false,
                },
                MultilineChunk {
                    body: "y".into(),
                    concat: false,
                },
            ],
            parent_batch_id: None,
        };
        dispatch_assembled_multiline(
            &tx,
            batch,
            None,
            None,
            &DidMaps::default(),
            None,
            &mut DeferredBatches::new(),
        )
        .await;
        match rx.recv().await.unwrap() {
            Event::Message { tags, .. } => {
                assert_eq!(tags.get("msgid").map(String::as_str), Some("01XYZ"));
                assert_eq!(
                    tags.get("time").map(String::as_str),
                    Some("2026-05-29T17:00:00.000Z")
                );
                assert_eq!(
                    tags.get("+freeq.at/payload").map(String::as_str),
                    Some("{}")
                );
            }
            other => panic!("expected Message, got {other:?}"),
        }
    }

    /// Outbound: Command::SendMultiline writes BATCH + N PRIVMSGs + BATCH-
    /// to the wire, with the batch tag on each chunk and concat tags
    /// passed through.
    #[tokio::test]
    async fn send_multiline_emits_batch_frames() {
        let mut buf: Vec<u8> = Vec::new();
        let cmd = Command::SendMultiline {
            target: "#room".into(),
            chunks: vec![
                MultilineChunk {
                    body: "one".into(),
                    concat: false,
                },
                MultilineChunk {
                    body: "two".into(),
                    concat: false,
                },
                MultilineChunk {
                    body: "three".into(),
                    concat: false,
                },
            ],
            opener_tags: std::collections::HashMap::new(),
        };
        execute_command(&mut buf, cmd, &None, &None, true)
            .await
            .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        // Find the batch id from the opener
        let opener_line = wire.lines().next().unwrap();
        assert!(opener_line.starts_with("BATCH +"));
        assert!(opener_line.contains("draft/multiline #room"));
        let batch_id = opener_line
            .strip_prefix("BATCH +")
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        // 3 chunks, all with batch=<id>
        for line in &["one", "two", "three"] {
            let pat = format!("@batch={batch_id} PRIVMSG #room :{line}");
            assert!(
                wire.contains(&pat),
                "expected line `{pat}` in wire:\n{wire}"
            );
        }
        // Closer
        assert!(wire.contains(&format!("BATCH -{batch_id}")));
    }

    #[tokio::test]
    async fn send_multiline_concat_tag_on_chunks() {
        let mut buf: Vec<u8> = Vec::new();
        let cmd = Command::SendMultiline {
            target: "#room".into(),
            chunks: vec![
                MultilineChunk {
                    body: "ENC1:abc".into(),
                    concat: false,
                },
                MultilineChunk {
                    body: "def".into(),
                    concat: true,
                },
                MultilineChunk {
                    body: "ghi".into(),
                    concat: true,
                },
            ],
            opener_tags: std::collections::HashMap::new(),
        };
        execute_command(&mut buf, cmd, &None, &None, true)
            .await
            .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        // First chunk: no concat tag
        assert!(wire.contains(":ENC1:abc"));
        let first_chunk_line = wire.lines().find(|l| l.contains(":ENC1:abc")).unwrap();
        assert!(!first_chunk_line.contains("draft/multiline-concat"));
        // Second + third chunks: concat tag present
        let def_line = wire.lines().find(|l| l.ends_with(":def")).unwrap();
        let ghi_line = wire.lines().find(|l| l.ends_with(":ghi")).unwrap();
        assert!(def_line.contains("draft/multiline-concat"));
        assert!(ghi_line.contains("draft/multiline-concat"));
    }

    #[tokio::test]
    async fn send_multiline_opener_tags_on_opener_only() {
        let mut buf: Vec<u8> = Vec::new();
        let mut opener_tags = std::collections::HashMap::new();
        opener_tags.insert("+reply".to_string(), "01ORIG".to_string());
        let cmd = Command::SendMultiline {
            target: "#room".into(),
            chunks: vec![
                MultilineChunk {
                    body: "a".into(),
                    concat: false,
                },
                MultilineChunk {
                    body: "b".into(),
                    concat: false,
                },
            ],
            opener_tags,
        };
        execute_command(&mut buf, cmd, &None, &None, true)
            .await
            .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let opener = wire.lines().find(|l| l.contains("BATCH +")).unwrap();
        let chunk_a = wire.lines().find(|l| l.ends_with(":a")).unwrap();
        let chunk_b = wire.lines().find(|l| l.ends_with(":b")).unwrap();
        assert!(opener.contains("+reply=01ORIG"));
        assert!(!chunk_a.contains("+reply=01ORIG"));
        assert!(!chunk_b.contains("+reply=01ORIG"));
    }

    /// When a signing key is present, the BATCH opener carries a
    /// `+freeq.at/sig` tag computed over the ASSEMBLED body (not any
    /// single chunk). The server's verification reads the sig from
    /// the assembled-message tags after multiline dispatch, so this
    /// is the only placement that lets client sigs verify.
    #[tokio::test]
    async fn send_multiline_signs_assembled_body_on_opener() {
        use ed25519_dalek::SigningKey;
        // ed25519-dalek 2.x re-exports the rand_core trait it needs.
        use ed25519_dalek::ed25519::signature::rand_core::OsRng;
        let mut rng = OsRng;
        let key = SigningKey::generate(&mut rng);
        let did = "did:plc:testkey".to_string();
        let mut buf: Vec<u8> = Vec::new();
        let cmd = Command::SendMultiline {
            target: "#room".into(),
            chunks: vec![
                MultilineChunk {
                    body: "hello".into(),
                    concat: false,
                },
                MultilineChunk {
                    body: "world".into(),
                    concat: false,
                },
                MultilineChunk {
                    body: "foo".into(),
                    concat: false,
                },
            ],
            opener_tags: std::collections::HashMap::new(),
        };
        execute_command(&mut buf, cmd, &Some(key.clone()), &Some(did.clone()), true)
            .await
            .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let opener = wire.lines().find(|l| l.contains("BATCH +")).unwrap();
        // Sig present on opener
        assert!(opener.contains("+freeq.at/sig="), "opener: {opener}");
        // NOT on any chunk
        for line in &["hello", "world", "foo"] {
            let chunk_line = wire
                .lines()
                .find(|l| l.ends_with(&format!(":{line}")))
                .unwrap();
            assert!(
                !chunk_line.contains("+freeq.at/sig"),
                "chunk should not carry sig: {chunk_line}"
            );
        }
        // The sig MUST verify over the assembled body — and now it does so
        // deterministically. The old canonical folded a wall clock the signer
        // minted and never transmitted, so this test used to try every second
        // in the last five and accept any hit. A receiver had no such luxury.
        let opener_tags = crate::irc::Message::parse(opener)
            .expect("opener parses")
            .tags;
        let sig_tag = opener_tags
            .get("+freeq.at/sig")
            .expect("opener carries the signature");
        let event_id = opener_tags
            .get(crate::chatsig::EVENT_ID_TAG)
            .expect("a signature covers an id the signer minted");
        let venue = crate::chatsig::channel_venue("#room");
        let doc = crate::chatsig::ChatDoc::message(&did, event_id, &venue, "hello\nworld\nfoo");
        doc.verify(sig_tag, &key.verifying_key())
            .expect("sig verifies over the assembled body, first try");
    }

    #[tokio::test]
    async fn send_multiline_empty_opener_tags_omits_tag_block() {
        let mut buf: Vec<u8> = Vec::new();
        let cmd = Command::SendMultiline {
            target: "#room".into(),
            chunks: vec![MultilineChunk {
                body: "x".into(),
                concat: false,
            }],
            opener_tags: std::collections::HashMap::new(),
        };
        execute_command(&mut buf, cmd, &None, &None, true)
            .await
            .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let opener = wire.lines().next().unwrap();
        // No leading "@..." tag block when there are no opener tags
        assert!(opener.starts_with("BATCH +"));
    }

    /// Auto-routing: `privmsg` with `\n`-bearing text and the
    /// `draft/multiline` + `batch` caps acked sends `SendMultiline`,
    /// one chunk per source line.
    #[tokio::test]
    async fn privmsg_auto_routes_to_multiline_when_cap_acked() {
        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let caps_acked: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
        let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        caps_acked
            .lock()
            .acked
            .insert("draft/multiline".to_string());
        caps_acked.lock().acked.insert("batch".to_string());
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked,
            did_maps,
        };
        handle.privmsg("#test", "alpha\nbeta\ngamma").await.unwrap();
        match cmd_rx.recv().await.unwrap() {
            Command::SendMultiline {
                target,
                chunks,
                opener_tags,
            } => {
                assert_eq!(target, "#test");
                assert!(opener_tags.is_empty());
                assert_eq!(chunks.len(), 3);
                assert_eq!(chunks[0].body, "alpha");
                assert_eq!(chunks[1].body, "beta");
                assert_eq!(chunks[2].body, "gamma");
                for c in &chunks {
                    assert!(!c.concat, "auto-routed chunks default to concat=false");
                }
            }
            other => panic!("expected SendMultiline, got {other:?}"),
        }
    }

    /// Without the multiline cap, `privmsg` falls back to a single
    /// `Privmsg` (existing behavior preserved — non-breaking).
    #[tokio::test]
    async fn privmsg_falls_back_to_single_when_cap_not_acked() {
        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let caps_acked: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
        let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        // No caps acked
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked,
            did_maps,
        };
        handle.privmsg("#test", "a\nb").await.unwrap();
        match cmd_rx.recv().await.unwrap() {
            Command::Privmsg { target, text, .. } => {
                assert_eq!(target, "#test");
                assert_eq!(text, "a\nb");
            }
            other => panic!("expected Privmsg, got {other:?}"),
        }
    }

    /// send_tagged with `\n`-bearing text auto-routes to SendMultiline
    /// with the caller's tags moved onto the BATCH opener — preserving
    /// the tag semantics (e.g. commit-reveal payloads) under the
    /// multiline path.
    #[tokio::test]
    async fn send_tagged_auto_routes_to_multiline_with_opener_tags() {
        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let caps_acked: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
        let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        caps_acked
            .lock()
            .acked
            .insert("draft/multiline".to_string());
        caps_acked.lock().acked.insert("batch".to_string());
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked,
            did_maps,
        };
        let mut tags = std::collections::HashMap::new();
        tags.insert("+freeq.at/event".to_string(), "reveal".to_string());
        tags.insert("+freeq.at/payload".to_string(), "%7B%7D".to_string());
        handle.send_tagged("#test", "x\ny\nz", tags).await.unwrap();
        match cmd_rx.recv().await.unwrap() {
            Command::SendMultiline {
                target,
                chunks,
                opener_tags,
            } => {
                assert_eq!(target, "#test");
                assert_eq!(chunks.len(), 3);
                assert_eq!(
                    opener_tags.get("+freeq.at/event").map(String::as_str),
                    Some("reveal")
                );
                assert_eq!(
                    opener_tags.get("+freeq.at/payload").map(String::as_str),
                    Some("%7B%7D")
                );
            }
            other => panic!("expected SendMultiline, got {other:?}"),
        }
    }

    /// Single-line text always uses `Privmsg`, never `SendMultiline`,
    /// regardless of cap state.
    #[tokio::test]
    async fn privmsg_single_line_never_routes_to_multiline() {
        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let caps_acked: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
        let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        caps_acked
            .lock()
            .acked
            .insert("draft/multiline".to_string());
        caps_acked.lock().acked.insert("batch".to_string());
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked,
            did_maps,
        };
        handle.privmsg("#test", "hello world").await.unwrap();
        match cmd_rx.recv().await.unwrap() {
            Command::Privmsg { target, text, .. } => {
                assert_eq!(target, "#test");
                assert_eq!(text, "hello world");
            }
            other => panic!("expected Privmsg, got {other:?}"),
        }
    }

    /// Whether a DM peer is addressing-grade known is something a client has
    /// to be able to ask: it is the difference between a signed first DM and
    /// an unsigned one, and the fix (ask the server who they are) is only
    /// worth doing when the answer is missing.
    #[tokio::test]
    async fn a_client_can_ask_whether_a_dm_peer_is_identified() {
        let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        did_maps.lock().learn("bob", "did:plc:bob", false);
        let (cmd_tx, _cmd_rx) = mpsc::channel(16);
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked: Arc::new(parking_lot::Mutex::new(CapsState::default())),
            did_maps,
        };

        assert_eq!(
            handle.identified_dm_peer("Bob").as_deref(),
            Some("did:plc:bob"),
            "a learned binding resolves, case-insensitively"
        );
        assert_eq!(
            handle.identified_dm_peer("did:plc:carol").as_deref(),
            Some("did:plc:carol"),
            "a peer addressed by DID is already identified"
        );
        assert_eq!(
            handle.identified_dm_peer("stranger"),
            None,
            "an unknown nick is exactly the case worth asking about"
        );
        assert_eq!(
            handle.identified_dm_peer("#room"),
            None,
            "a channel is not a DM peer"
        );
    }

    /// A mutation in a DM addresses the peer's DID whenever we know it, the
    /// same resolution a message send does. Routing them differently is what
    /// left reactions and deletes in a DM unsigned: the signer derives the
    /// venue from the target it is handed, and a bare nick has no venue any
    /// verifier could rebuild.
    #[tokio::test]
    async fn a_dm_mutation_addresses_the_peer_did_when_it_is_known() {
        use ed25519_dalek::SigningKey;

        let root = "01ROOTMSGID0000000000000FF";
        let peer = "did:plc:peer";
        let did = "did:plc:mutator";
        let key = SigningKey::from_bytes(&[11u8; 32]);

        let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        did_maps.lock().learn("bob", peer, false);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked: Arc::new(parking_lot::Mutex::new(CapsState::default())),
            did_maps,
        };

        handle.delete_message("bob", root).await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            cmd_rx.recv().await.unwrap(),
            &Some(key.clone()),
            &Some(did.to_string()),
            true,
        )
        .await
        .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let sent = crate::irc::Message::parse(wire.trim_end()).expect("parses");
        assert_eq!(
            sent.params,
            vec![peer.to_string()],
            "a known peer is addressed by DID: {wire}"
        );
        let sig = sent
            .tags
            .get(crate::sigtag::SIG_TAG)
            .unwrap_or_else(|| panic!("a DM mutation with a knowable venue is signed: {wire}"));
        let event_id = sent.tags.get(crate::chatsig::EVENT_ID_TAG).unwrap();
        crate::chatsig::ChatDoc::mutation(
            crate::chatsig::Mutation::Delete,
            did,
            event_id,
            &crate::chatsig::dm_venue(did, peer),
            root,
        )
        .verify(sig, &key.verifying_key())
        .expect("the mutation binds the sorted DID pair");
    }

    /// An unknown peer still gets the mutation — unsigned, addressed by nick,
    /// and without an error. A guest has no DID to resolve to, and refusing
    /// to delete your own message because the other end is a guest would be
    /// a worse failure than sending it unsigned.
    #[tokio::test]
    async fn a_dm_mutation_to_an_unknown_peer_still_sends_unsigned() {
        use ed25519_dalek::SigningKey;

        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked: Arc::new(parking_lot::Mutex::new(CapsState::default())),
            did_maps: Arc::new(parking_lot::Mutex::new(DidMapsState::default())),
        };

        handle
            .react("stranger", "👍", "01ROOTMSGID000000000000GG")
            .await
            .unwrap();
        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            cmd_rx.recv().await.unwrap(),
            &Some(SigningKey::from_bytes(&[12u8; 32])),
            &Some("did:plc:mutator".to_string()),
            true,
        )
        .await
        .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let sent = crate::irc::Message::parse(wire.trim_end()).expect("parses");
        assert_eq!(sent.params, vec!["stranger".to_string()], "{wire}");
        assert!(!sent.tags.contains_key(crate::sigtag::SIG_TAG), "{wire}");
        assert_eq!(
            sent.tags.get("+react").map(String::as_str),
            Some("👍"),
            "the reaction itself still goes out: {wire}"
        );
    }

    /// Channel targets are not DM peers and must pass through resolution
    /// untouched, including the rarer `&` prefix.
    #[tokio::test]
    async fn a_channel_mutation_target_is_never_rewritten() {
        let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        did_maps.lock().learn("bob", "did:plc:peer", false);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked: Arc::new(parking_lot::Mutex::new(CapsState::default())),
            did_maps,
        };

        for target in ["#room", "&local"] {
            handle.typing_start(target).await.unwrap();
            match cmd_rx.recv().await.unwrap() {
                Command::Tagmsg { target: t, .. } => assert_eq!(t, target),
                other => panic!("expected Tagmsg, got {other:?}"),
            }
        }
    }

    /// Removing a reaction travels the same signed path as adding one: the
    /// handle emits the tag shape the mutation signer already recognizes, so
    /// against a server that negotiated the cap the TAGMSG carries the event
    /// id and the signature over the removal — and against one that didn't,
    /// exactly the tags a legacy client would send.
    #[tokio::test]
    async fn unreact_is_signed_when_the_server_verifies_documents() {
        use ed25519_dalek::SigningKey;

        let root = "01ROOTMSGID0000000000000EE";
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let did = "did:plc:unreactor";

        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked: Arc::new(parking_lot::Mutex::new(CapsState::default())),
            did_maps: Arc::new(parking_lot::Mutex::new(DidMapsState::default())),
        };

        // Signed against a verifying server, and the signature is over the
        // Unreact document a receiver rebuilds from this very line.
        handle.unreact("#room", "👍", root).await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            cmd_rx.recv().await.unwrap(),
            &Some(key.clone()),
            &Some(did.to_string()),
            true,
        )
        .await
        .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let sent = crate::irc::Message::parse(wire.trim_end()).expect("parses");
        assert_eq!(sent.command, "TAGMSG");
        assert_eq!(sent.params, vec!["#room".to_string()]);
        assert_eq!(
            sent.tags.get("+freeq.at/unreact").map(String::as_str),
            Some("👍"),
            "the removal names its emoji: {wire}"
        );
        assert_eq!(
            sent.tags.get("+reply").map(String::as_str),
            Some(root),
            "and the message it acts on: {wire}"
        );
        let event_id = sent
            .tags
            .get(crate::chatsig::EVENT_ID_TAG)
            .unwrap_or_else(|| panic!("event id must travel with the signature: {wire}"));
        let sig = sent
            .tags
            .get(crate::sigtag::SIG_TAG)
            .unwrap_or_else(|| panic!("a removal is durable state — sign it: {wire}"));
        crate::chatsig::ChatDoc::mutation(
            crate::chatsig::Mutation::Unreact,
            did,
            event_id,
            &crate::chatsig::channel_venue("#room"),
            root,
        )
        .with_emoji("👍")
        .verify(sig, &key.verifying_key())
        .expect("the unreact signature verifies over the mutation document");

        // And byte-identical to legacy against a server that never offered
        // the cap: no id, no signature.
        handle.unreact("#room", "👍", root).await.unwrap();
        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            cmd_rx.recv().await.unwrap(),
            &Some(key),
            &Some(did.to_string()),
            false,
        )
        .await
        .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let sent = crate::irc::Message::parse(wire.trim_end()).expect("parses");
        assert!(!sent.tags.contains_key(crate::sigtag::SIG_TAG), "{wire}");
        assert!(
            !sent.tags.contains_key(crate::chatsig::EVENT_ID_TAG),
            "{wire}"
        );
    }

    /// A coordination event is the artifact the server stores and serves back
    /// as a task card and an audit row, so it signs standalone — over its own
    /// document, under the id the caller was handed.
    #[tokio::test]
    async fn a_coordination_event_is_signed_over_its_own_document() {
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[11u8; 32]);
        let did = "did:plc:emitter";
        let caps: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
        caps.lock().acked.insert(MSGSIG_CAP.to_string());
        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked: caps,
            did_maps: Arc::new(parking_lot::Mutex::new(DidMapsState::default())),
        };

        // Driven through the generic emitter: this is a test of the
        // coordination document, and the helper that used to send one now
        // sends an act event instead.
        let task_id = handle
            .emit_event(
                "#room",
                "task_request",
                r#"{"description":"ship it"}"#,
                None,
                "📋 New task: ship it",
            )
            .await
            .unwrap();
        assert_eq!(task_id.len(), 26, "a signed event is filed under a ULID");

        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            cmd_rx.recv().await.unwrap(),
            &Some(key.clone()),
            &Some(did.to_string()),
            true,
        )
        .await
        .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let mut lines = wire.lines();
        let tagmsg = crate::irc::Message::parse(lines.next().unwrap()).expect("parses");
        let privmsg = crate::irc::Message::parse(lines.next().unwrap()).expect("parses");

        assert_eq!(tagmsg.command, "TAGMSG");
        assert!(
            !tagmsg.tags.contains_key("msgid"),
            "the self-minted legacy id is gone: {wire}"
        );
        assert_eq!(
            tagmsg.tags.get(crate::chatsig::EVENT_ID_TAG),
            Some(&task_id),
            "the id the caller holds is the id the signature covers: {wire}"
        );
        let payload = tagmsg.tags.get("+freeq.at/payload").expect("payload rides");
        crate::chatsig::ChatDoc::coordination(
            did,
            &task_id,
            &crate::chatsig::channel_venue("#room"),
            "task_request",
        )
        .with_payload(payload)
        .verify(
            tagmsg.tags.get(crate::sigtag::SIG_TAG).expect("signed"),
            &key.verifying_key(),
        )
        .expect("the signature verifies over the coordination document");

        // The companion message is a message: its own id, its own signature.
        // The TAGMSG is the event; the companion is a rendering of it and
        // carries no claim to the event's id.
        assert_eq!(privmsg.command, "PRIVMSG");
        let message_id = privmsg
            .tags
            .get(crate::chatsig::EVENT_ID_TAG)
            .expect("the companion signs too");
        assert_ne!(message_id, &task_id, "each document signs its own id");
        let venue = crate::chatsig::channel_venue("#room");
        let mut doc = crate::chatsig::ChatDoc::message(did, message_id, &venue, &privmsg.params[1]);
        let coord: Vec<(String, String)> = privmsg
            .tags
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        doc = doc.with_coord(coord.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        doc.verify(
            privmsg.tags.get(crate::sigtag::SIG_TAG).expect("signed"),
            &key.verifying_key(),
        )
        .expect("the companion verifies over the message document");
    }

    /// An event that refers to a task covers the reference it names:
    /// re-pointing a completion at other work would otherwise still read as
    /// signed.
    #[tokio::test]
    async fn a_coordination_event_covers_the_task_it_refers_to() {
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[12u8; 32]);
        let did = "did:plc:emitter";
        let root = "01KYVT1W2P0000000000000000";
        let caps: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
        caps.lock().acked.insert(MSGSIG_CAP.to_string());
        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked: caps,
            did_maps: Arc::new(parking_lot::Mutex::new(DidMapsState::default())),
        };

        handle
            .emit_event(
                "#room",
                "task_complete",
                r#"{"summary":"done"}"#,
                Some(root),
                "🎉 Task complete: done",
            )
            .await
            .unwrap();
        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            cmd_rx.recv().await.unwrap(),
            &Some(key.clone()),
            &Some(did.to_string()),
            true,
        )
        .await
        .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let tagmsg = crate::irc::Message::parse(wire.lines().next().unwrap()).expect("parses");
        let event_id = tagmsg.tags.get(crate::chatsig::EVENT_ID_TAG).unwrap();
        let payload = tagmsg.tags.get("+freeq.at/payload").unwrap();
        let sig = tagmsg.tags.get(crate::sigtag::SIG_TAG).unwrap();
        assert_eq!(tagmsg.tags.get("+freeq.at/ref"), Some(&root.to_string()));

        let venue = crate::chatsig::channel_venue("#room");
        crate::chatsig::ChatDoc::coordination(did, event_id, &venue, "task_complete")
            .with_payload(payload)
            .with_ref(root)
            .verify(sig, &key.verifying_key())
            .expect("verifies over the document it named");
        assert!(
            crate::chatsig::ChatDoc::coordination(did, event_id, &venue, "task_complete")
                .with_payload(payload)
                .with_ref("01KYVT9ZZZ0000000000000000")
                .verify(sig, &key.verifying_key())
                .is_err(),
            "a re-pointed reference is tampering"
        );
    }

    /// Against a server that never offered the cap, the pair is the pair a
    /// pre-signing client sent — same tags, same order, same legacy id — so
    /// ref-linkage keeps working where nothing has been deployed yet.
    #[tokio::test]
    async fn a_coordination_event_against_a_legacy_server_is_the_line_it_always_was() {
        use ed25519_dalek::SigningKey;

        let (cmd_tx, mut cmd_rx) = mpsc::channel(16);
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            caps_acked: Arc::new(parking_lot::Mutex::new(CapsState::default())),
            did_maps: Arc::new(parking_lot::Mutex::new(DidMapsState::default())),
        };

        let task_id = handle
            .emit_event(
                "#room",
                "task_update",
                r#"{"phase":"reviewing","summary":"looking at it"}"#,
                Some("task-abc"),
                "🔄 [reviewing] looking at it",
            )
            .await
            .unwrap();
        assert_eq!(task_id.len(), 32, "the legacy id format is 32 hex digits");

        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            cmd_rx.recv().await.unwrap(),
            &Some(SigningKey::from_bytes(&[13u8; 32])),
            &Some("did:plc:emitter".to_string()),
            false,
        )
        .await
        .unwrap();
        let tags = format!(
            "+freeq.at/event=task_update;msgid={task_id};\
             +freeq.at/payload={{\"phase\":\"reviewing\",\"summary\":\"looking%20at%20it\"}};\
             +freeq.at/ref=task-abc"
        );
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            format!(
                "@{tags} TAGMSG #room\r\n@{tags} PRIVMSG #room :🔄 [reviewing] looking at it\r\n"
            )
        );
    }

    /// A session key is registered only with a server that asked for the
    /// signing cap. A server that never advertised it cannot verify a client
    /// document, so it would file a public key it will never use — and the
    /// registration is a command an older server has no reason to know at all.
    /// Against such a server an updated client stays silent on the subject.
    #[tokio::test]
    async fn the_session_key_is_registered_only_where_it_can_be_used() {
        /// Drive a whole registration against a server advertising `caps`,
        /// and return everything the client wrote.
        async fn client_wire(caps: &str) -> String {
            use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

            let (client_side, mut server_side) = tokio::io::duplex(8192);
            let (event_tx, _event_rx) = mpsc::channel::<Event>(64);
            let (_cmd_tx, cmd_rx) = mpsc::channel::<Command>(16);
            let config = ConnectConfig {
                server_addr: "test".to_string(),
                nick: "tester".to_string(),
                user: "tester".to_string(),
                realname: "tester".to_string(),
                tls: false,
                tls_insecure: false,
                web_token: None,
                websocket_url: None,
                ..Default::default()
            };
            let (reader, writer) = tokio::io::split(client_side);
            tokio::spawn(async move {
                let _ = run_irc(
                    BufReader::new(reader),
                    writer,
                    &config,
                    None,
                    event_tx,
                    cmd_rx,
                    mpsc::channel::<Command>(1).0.downgrade(),
                    Arc::new(parking_lot::Mutex::new(HashMap::new())),
                    Arc::new(parking_lot::Mutex::new(CapsState::default())),
                    Arc::new(parking_lot::Mutex::new(DidMapsState::default())),
                )
                .await;
            });

            for line in [
                format!(":srv CAP * LS :{caps}"),
                format!(":srv CAP * ACK :{caps}"),
                ":srv 900 tester :You are now logged in as did:plc:tester".to_string(),
                ":srv 903 tester :SASL authentication successful".to_string(),
                ":srv 001 tester :Welcome".to_string(),
            ] {
                server_side
                    .write_all(format!("{line}\r\n").as_bytes())
                    .await
                    .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }

            let mut wire = Vec::new();
            let mut chunk = vec![0u8; 4096];
            while let Ok(Ok(n)) = tokio::time::timeout(
                std::time::Duration::from_millis(120),
                server_side.read(&mut chunk),
            )
            .await
            {
                if n == 0 {
                    break;
                }
                wire.extend_from_slice(&chunk[..n]);
            }
            String::from_utf8_lossy(&wire).into_owned()
        }

        let signing = client_wire(&format!("sasl message-tags server-time {MSGSIG_CAP}")).await;
        assert!(
            signing.contains("MSGSIG "),
            "a server that verifies documents gets the key: {signing:?}"
        );

        let legacy = client_wire("sasl message-tags server-time").await;
        assert!(
            !legacy.contains("MSGSIG"),
            "a server that never offered the cap must not be sent a key: {legacy:?}"
        );
        assert!(
            legacy.contains("CAP REQ"),
            "the rest of registration is unchanged: {legacy:?}"
        );
    }

    /// A task event is only delivered to a session that asked for it: the
    /// server gates act TAGMSGs on the `freeq.at/act` cap being acked. A
    /// client that renders task cards but never asks receives nothing at all.
    #[tokio::test]
    async fn a_client_asks_for_the_task_events_it_renders() {
        async fn requested_caps(advertised: &str) -> String {
            use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

            let (client_side, mut server_side) = tokio::io::duplex(8192);
            let (event_tx, _event_rx) = mpsc::channel::<Event>(64);
            let (_cmd_tx, cmd_rx) = mpsc::channel::<Command>(16);
            let config = ConnectConfig {
                server_addr: "test".to_string(),
                nick: "tester".to_string(),
                user: "tester".to_string(),
                realname: "tester".to_string(),
                tls: false,
                tls_insecure: false,
                web_token: None,
                websocket_url: None,
                ..Default::default()
            };
            let (reader, writer) = tokio::io::split(client_side);
            tokio::spawn(async move {
                let _ = run_irc(
                    BufReader::new(reader),
                    writer,
                    &config,
                    None,
                    event_tx,
                    cmd_rx,
                    mpsc::channel::<Command>(1).0.downgrade(),
                    Arc::new(parking_lot::Mutex::new(HashMap::new())),
                    Arc::new(parking_lot::Mutex::new(CapsState::default())),
                    Arc::new(parking_lot::Mutex::new(DidMapsState::default())),
                )
                .await;
            });

            server_side
                .write_all(format!(":srv CAP * LS :{advertised}\r\n").as_bytes())
                .await
                .unwrap();
            let mut wire = Vec::new();
            let mut chunk = vec![0u8; 4096];
            while let Ok(Ok(n)) = tokio::time::timeout(
                std::time::Duration::from_millis(150),
                server_side.read(&mut chunk),
            )
            .await
            {
                if n == 0 {
                    break;
                }
                wire.extend_from_slice(&chunk[..n]);
            }
            String::from_utf8_lossy(&wire).into_owned()
        }

        let offered = requested_caps("message-tags server-time batch freeq.at/act").await;
        assert!(
            offered.contains("freeq.at/act"),
            "a server offering task events is asked for them: {offered:?}"
        );

        let absent = requested_caps("message-tags server-time batch").await;
        assert!(
            !absent.contains("freeq.at/act"),
            "a server that never offered it is not asked: {absent:?}"
        );
    }

    /// CHATHISTORY replays multi-line messages as a `draft/multiline`
    /// BATCH nested inside the outer `chathistory` BATCH. This test
    /// drives that exact wire shape through `run_irc` and verifies the
    /// SDK assembles the inner batch into one `Event::Message` with
    /// the full body — the bug we suspected on Android shows up here
    /// if it's actually in the SDK rather than the Android UI.
    #[tokio::test]
    async fn nested_chathistory_batch_assembles_inner_multiline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

        let (client_side, mut server_side) = tokio::io::duplex(8192);
        let (event_tx, mut event_rx) = mpsc::channel::<Event>(32);
        let (_cmd_tx, cmd_rx) = mpsc::channel::<Command>(16);
        let echo_registry: EchoRegistry = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let caps_acked: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
        let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        let config = ConnectConfig {
            server_addr: "test".to_string(),
            nick: "tester".to_string(),
            user: "tester".to_string(),
            realname: "tester".to_string(),
            tls: false,
            tls_insecure: false,
            web_token: None,
            websocket_url: None,
            ..Default::default()
        };
        let (reader, writer) = tokio::io::split(client_side);

        tokio::spawn(async move {
            let _ = run_irc(
                BufReader::new(reader),
                writer,
                &config,
                None,
                event_tx,
                cmd_rx,
                mpsc::channel::<Command>(1).0.downgrade(),
                echo_registry,
                caps_acked,
                did_maps,
            )
            .await;
        });

        // Drain whatever run_irc writes on startup (CAP LS / NICK / USER)
        // so the duplex buffer doesn't fill and block.
        let mut drain = vec![0u8; 1024];
        let _ = tokio::time::timeout(
            tokio::time::Duration::from_millis(150),
            server_side.read(&mut drain),
        )
        .await;

        // Server-side wire: chathistory BATCH containing an inner
        // draft/multiline BATCH (two chunks) plus a regular PRIVMSG
        // sibling, then the chathistory closer. Matches what
        // freeq-server emits for stored multi-line rows during
        // CHATHISTORY replay (see freeq-server src/connection/messaging.rs
        // around the "nested BATCH path" comment).
        let wire = concat!(
            ":srv BATCH +cht1 chathistory #room\r\n",
            "@msgid=ML1;time=2026-05-30T18:00:00.000Z;batch=cht1 ",
            ":alice!a@h BATCH +ml1 draft/multiline #room\r\n",
            "@batch=ml1 :alice!a@h PRIVMSG #room :first line\r\n",
            "@batch=ml1 :alice!a@h PRIVMSG #room :second line\r\n",
            "@batch=cht1 BATCH -ml1\r\n",
            "@batch=cht1;msgid=R2 :bob!b@h PRIVMSG #room :sibling regular msg\r\n",
            ":srv BATCH -cht1\r\n",
        );
        server_side.write_all(wire.as_bytes()).await.unwrap();
        server_side.flush().await.unwrap();

        // Collect events until we hit the BatchEnd for cht1, or timeout.
        let mut events = Vec::new();
        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(800), async {
            while let Some(ev) = event_rx.recv().await {
                let done = matches!(&ev, Event::BatchEnd { id } if id == "cht1");
                events.push(ev);
                if done {
                    break;
                }
            }
        })
        .await;

        // The assembled multi-line should arrive as Event::Message with
        // text = "first line\nsecond line". Filter out RawLine noise.
        let assembled: Vec<&str> = events
            .iter()
            .filter_map(|e| match e {
                Event::Message { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();

        assert!(
            assembled.contains(&"first line\nsecond line"),
            "assembled multi-line message not found. messages dispatched: {assembled:#?}\nall events: {events:#?}",
        );
        assert!(
            assembled.iter().any(|t| t.contains("sibling regular msg")),
            "regular sibling PRIVMSG should also have been dispatched. got: {assembled:#?}",
        );
        let assembled_multiline_tags = events.iter().find_map(|e| match e {
            Event::Message { text, tags, .. } if text == "first line\nsecond line" => Some(tags),
            _ => None,
        });
        assert_eq!(
            assembled_multiline_tags
                .and_then(|tags| tags.get("batch"))
                .map(String::as_str),
            Some("cht1"),
            "assembled nested multiline history message must retain parent chathistory batch tag. events: {events:#?}",
        );
    }

    /// Same as the prior test but with the exact wire shape that smoke
    /// scenario B10 produces during CHATHISTORY replay: a multi-line
    /// message whose body is a label + a fenced code block (backticks +
    /// rust source). If the SDK assembles this with the full text
    /// preserved byte-exact, any "only line 1 shows" symptom on a
    /// client is the client's render layer, not the SDK.
    #[tokio::test]
    async fn nested_chathistory_batch_assembles_codeblock_byte_exact() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

        let (client_side, mut server_side) = tokio::io::duplex(8192);
        let (event_tx, mut event_rx) = mpsc::channel::<Event>(32);
        let (_cmd_tx, cmd_rx) = mpsc::channel::<Command>(16);
        let echo_registry: EchoRegistry = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let caps_acked: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
        let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        let config = ConnectConfig {
            server_addr: "test".to_string(),
            nick: "tester".to_string(),
            user: "tester".to_string(),
            realname: "tester".to_string(),
            tls: false,
            tls_insecure: false,
            web_token: None,
            websocket_url: None,
            ..Default::default()
        };
        let (reader, writer) = tokio::io::split(client_side);

        tokio::spawn(async move {
            let _ = run_irc(
                BufReader::new(reader),
                writer,
                &config,
                None,
                event_tx,
                cmd_rx,
                mpsc::channel::<Command>(1).0.downgrade(),
                echo_registry,
                caps_acked,
                did_maps,
            )
            .await;
        });

        let mut drain = vec![0u8; 1024];
        let _ = tokio::time::timeout(
            tokio::time::Duration::from_millis(150),
            server_side.read(&mut drain),
        )
        .await;

        // Exact b10 body: label + fenced rust block, as the smoke sends.
        // Six lines = six chunks in CHATHISTORY replay.
        let wire = concat!(
            ":srv BATCH +cht1 chathistory #room\r\n",
            "@msgid=B10;time=2026-05-30T18:00:00.000Z;batch=cht1 ",
            ":alice!a@h BATCH +ml1 draft/multiline #room\r\n",
            "@batch=ml1 :alice!a@h PRIVMSG #room :b10-stamp\r\n",
            "@batch=ml1 :alice!a@h PRIVMSG #room :```\r\n",
            "@batch=ml1 :alice!a@h PRIVMSG #room :fn main() {\r\n",
            "@batch=ml1 :alice!a@h PRIVMSG #room :    println!(\"hello\");\r\n",
            "@batch=ml1 :alice!a@h PRIVMSG #room :}\r\n",
            "@batch=ml1 :alice!a@h PRIVMSG #room :```\r\n",
            "@batch=cht1 BATCH -ml1\r\n",
            ":srv BATCH -cht1\r\n",
        );
        server_side.write_all(wire.as_bytes()).await.unwrap();
        server_side.flush().await.unwrap();

        let mut events = Vec::new();
        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(800), async {
            while let Some(ev) = event_rx.recv().await {
                let done = matches!(&ev, Event::BatchEnd { id } if id == "cht1");
                events.push(ev);
                if done {
                    break;
                }
            }
        })
        .await;

        let expected = "b10-stamp\n```\nfn main() {\n    println!(\"hello\");\n}\n```";
        let got = events.iter().find_map(|e| match e {
            Event::Message { text, .. } if text.starts_with("b10-stamp") => Some(text.clone()),
            _ => None,
        });
        assert_eq!(
            got.as_deref(),
            Some(expected),
            "codeblock body should be assembled byte-exact. events: {events:#?}",
        );
    }
}

#[cfg(test)]
mod connect_config_tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        assert!(ConnectConfig::default().validate().is_ok());
    }

    #[test]
    fn rejects_empty_and_oversized_nick() {
        let c = ConnectConfig {
            nick: String::new(),
            ..Default::default()
        };
        assert!(c.validate().is_err());
        let c = ConnectConfig {
            nick: "x".repeat(65),
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn rejects_nick_with_protocol_characters() {
        for bad in ["a b", "a,b", "a*b", "a?b", "a!b", "a@b", "a#b", "a\rb"] {
            let c = ConnectConfig {
                nick: bad.to_string(),
                ..Default::default()
            };
            assert!(c.validate().is_err(), "nick {bad:?} should be rejected");
        }
    }

    #[test]
    fn rejects_empty_server_addr_and_user() {
        let c = ConnectConfig {
            server_addr: String::new(),
            ..Default::default()
        };
        assert!(c.validate().is_err());

        let c = ConnectConfig {
            user: String::new(),
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }

    #[tokio::test]
    async fn establish_connection_enforces_validation() {
        let c = ConnectConfig {
            nick: "bad nick".to_string(),
            ..Default::default()
        };
        let err = match establish_connection(&c).await {
            Ok(_) => panic!("invalid config must not connect"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("invalid ConnectConfig"),
            "got: {err}"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests for the run_irc protocol loop and execute_command wire formatting.
//
// These complement multiline_tests (which pin batch assembly) by covering the
// core IRC state-machine paths that previously had zero dedicated tests:
//   • PING keepalive → PONG reply
//   • 001 RPL_WELCOME → Event::Registered + pending-command flush
//   • 433 ERR_NICKNAMEINUSE → suffix retry / eventual Disconnected
//   • 904 SASL failure → Event::AuthFailed, then the connection ends (no CAP END)
//   • Command::Raw injection stripping (\r \n \0 removed)
//   • Command::Privmsg wire format without / with signing key
//   • JOIN / PART → Event::Joined / Event::Parted
//   • Server EOF → Event::Disconnected
// ─────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod irc_loop_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

    /// Build a minimal ConnectConfig suitable for unit tests.
    fn test_config(nick: &str) -> ConnectConfig {
        ConnectConfig {
            server_addr: "test:6667".to_string(),
            nick: nick.to_string(),
            user: "tester".to_string(),
            realname: "Test User".to_string(),
            tls: false,
            tls_insecure: false,
            web_token: None,
            websocket_url: None,
            ..Default::default()
        }
    }

    /// Spin up run_irc over a tokio duplex and drain the startup bytes
    /// (CAP LS / NICK / USER) that run_irc writes immediately.
    async fn start_run_irc(
        nick: &str,
    ) -> (
        tokio::io::DuplexStream, // "server side" – we write IRC lines here
        mpsc::Receiver<Event>,
        mpsc::Sender<Command>,
    ) {
        let (client_side, server_side) = tokio::io::duplex(16_384);
        let (event_tx, event_rx) = mpsc::channel::<Event>(64);
        let (cmd_tx, cmd_rx) = mpsc::channel::<Command>(64);
        let echo_registry: EchoRegistry = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let caps_acked: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
        let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        let config = test_config(nick);

        let (reader, writer) = tokio::io::split(client_side);
        tokio::spawn(async move {
            let _ = run_irc(
                BufReader::new(reader),
                writer,
                &config,
                None,
                event_tx,
                cmd_rx,
                mpsc::channel::<Command>(1).0.downgrade(),
                echo_registry,
                caps_acked,
                did_maps,
            )
            .await;
        });

        // Drain the startup burst (CAP LS / NICK / USER) so the duplex
        // buffer doesn't fill and block the spawned run_irc task.
        let mut server_side = server_side;
        let mut drain = vec![0u8; 512];
        let _ = tokio::time::timeout(
            tokio::time::Duration::from_millis(150),
            server_side.read(&mut drain),
        )
        .await;

        (server_side, event_rx, cmd_tx)
    }

    // ── PING → PONG ──────────────────────────────────────────────────────────

    /// When the server sends a PING, run_irc must reply with PONG :<token>.
    #[tokio::test]
    async fn ping_elicits_pong_reply() {
        let (mut server, _events, _cmd) = start_run_irc("pinger").await;

        server
            .write_all(b":srv PING :abc123\r\n")
            .await
            .expect("write PING");
        server.flush().await.unwrap();

        // Read back whatever run_irc writes. PONG should appear quickly.
        let mut buf = vec![0u8; 256];
        let n = tokio::time::timeout(
            tokio::time::Duration::from_millis(400),
            server.read(&mut buf),
        )
        .await
        .expect("timeout waiting for PONG")
        .expect("read error");

        let wire = String::from_utf8_lossy(&buf[..n]);
        assert!(
            wire.contains("PONG :abc123"),
            "expected PONG :abc123 in:\n{wire}"
        );
    }

    /// PONG must also be sent when the PING token is empty.
    #[tokio::test]
    async fn ping_with_empty_token_sends_pong() {
        let (mut server, _events, _cmd) = start_run_irc("pinger2").await;

        server.write_all(b"PING :\r\n").await.unwrap();
        server.flush().await.unwrap();

        let mut buf = vec![0u8; 256];
        let n = tokio::time::timeout(
            tokio::time::Duration::from_millis(400),
            server.read(&mut buf),
        )
        .await
        .expect("timeout waiting for PONG")
        .expect("read error");

        let wire = String::from_utf8_lossy(&buf[..n]);
        assert!(wire.contains("PONG :"), "expected PONG : in:\n{wire}");
    }

    // ── 001 RPL_WELCOME → Registered ─────────────────────────────────────────

    /// 001 must emit Event::Registered with the nick the server assigned.
    #[tokio::test]
    async fn welcome_001_emits_registered_event() {
        let (mut server, mut events, _cmd) = start_run_irc("alice").await;

        server
            .write_all(b":srv 001 alice :Welcome to IRC\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Registered { nick } = ev {
                    return nick;
                }
            }
            String::new()
        })
        .await
        .expect("timeout waiting for Registered");

        assert_eq!(got, "alice");
    }

    /// Commands sent via the cmd channel BEFORE 001 are queued and flushed
    /// to the wire once registration completes (IRC servers drop JOIN etc.
    /// sent before 001).
    #[tokio::test]
    async fn commands_queued_before_001_are_flushed_after_registration() {
        let (mut server, mut events, cmd_tx) = start_run_irc("bob").await;

        // Queue a JOIN before the server sends 001.
        cmd_tx
            .send(Command::Join("#lobby".to_string()))
            .await
            .unwrap();

        // Give run_irc time to enqueue it (it can't write yet — not registered).
        tokio::time::sleep(tokio::time::Duration::from_millis(30)).await;

        // Now send 001 to trigger registration.
        server
            .write_all(b":srv 001 bob :Welcome\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        // Wait for the Registered event so we know run_irc processed 001.
        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if matches!(ev, Event::Registered { .. }) {
                    break;
                }
            }
        })
        .await;

        // Now read everything run_irc wrote back to us.
        let mut buf = vec![0u8; 512];
        let n = tokio::time::timeout(
            tokio::time::Duration::from_millis(400),
            server.read(&mut buf),
        )
        .await
        .expect("timeout waiting for JOIN")
        .unwrap_or(0);

        let wire = String::from_utf8_lossy(&buf[..n]);
        assert!(
            wire.contains("JOIN #lobby"),
            "queued JOIN should appear after 001, got:\n{wire}"
        );
    }

    // ── 433 ERR_NICKNAMEINUSE ─────────────────────────────────────────────────

    /// On the first 433, run_irc should try nick+"1".
    #[tokio::test]
    async fn nick_in_use_first_retry_appends_1() {
        let (mut server, _events, _cmd) = start_run_irc("charlie").await;

        server
            .write_all(b":srv 433 * charlie :Nickname is already in use\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let mut buf = vec![0u8; 256];
        let n = tokio::time::timeout(
            tokio::time::Duration::from_millis(400),
            server.read(&mut buf),
        )
        .await
        .expect("timeout waiting for NICK retry")
        .unwrap_or(0);

        let wire = String::from_utf8_lossy(&buf[..n]);
        assert!(
            wire.contains("NICK charlie1"),
            "expected NICK charlie1, got:\n{wire}"
        );
    }

    /// After 6 consecutive 433s (exceeding the 5-retry cap), run_irc should
    /// emit Event::Disconnected rather than looping forever.
    #[tokio::test]
    async fn nick_in_use_too_many_retries_disconnects() {
        let (mut server, mut events, _cmd) = start_run_irc("dave").await;

        // Send 6 × 433.  run_irc allows up to 5 retries; the 6th hits the
        // `give up` branch and emits Disconnected.
        for i in 0..6u8 {
            let nick_attempt = if i == 0 {
                "dave".to_string()
            } else {
                format!("dave{i}")
            };
            let line = format!(":srv 433 * {nick_attempt} :Nickname is already in use\r\n");
            server.write_all(line.as_bytes()).await.unwrap();
            server.flush().await.unwrap();
            // Small pause so run_irc's select! can process each line.
            tokio::time::sleep(tokio::time::Duration::from_millis(20)).await;
        }

        let got_disconnect = tokio::time::timeout(tokio::time::Duration::from_millis(500), async {
            while let Some(ev) = events.recv().await {
                if matches!(ev, Event::Disconnected { .. }) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);

        assert!(
            got_disconnect,
            "expected Event::Disconnected after 6 nick-in-use errors"
        );
    }

    // ── 904 SASL failure ─────────────────────────────────────────────────────

    /// A 904 with no FAIL before it is a final refusal: the client says so,
    /// reports the drop, and ends the connection itself. It sends no
    /// `CAP END`, which would have finished registering it as a guest.
    #[tokio::test]
    async fn a_904_ends_the_connection() {
        let (mut server, mut events, _cmd) = start_run_irc("eve").await;
        server
            .write_all(b":srv 904 eve :SASL authentication failed\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let seen = tokio::time::timeout(tokio::time::Duration::from_secs(2), async {
            let mut seen = Vec::new();
            while let Some(ev) = events.recv().await {
                match ev {
                    Event::AuthFailed { reason } => seen.push(format!("AuthFailed {reason}")),
                    Event::Disconnected { reason } => {
                        seen.push(format!("Disconnected {reason}"));
                        break;
                    }
                    Event::Registered { .. } => seen.push("Registered".into()),
                    _ => {}
                }
            }
            seen
        })
        .await
        .expect("the refusal and the drop");
        assert_eq!(
            seen,
            vec![
                "AuthFailed SASL authentication failed".to_string(),
                "Disconnected SASL authentication failed".to_string(),
            ]
        );

        // The client has closed its side: the server reads to end-of-stream,
        // and nothing it read is a CAP END.
        let mut wire = Vec::new();
        tokio::time::timeout(
            tokio::time::Duration::from_secs(2),
            server.read_to_end(&mut wire),
        )
        .await
        .expect("end-of-stream at the server")
        .unwrap();
        let wire = String::from_utf8_lossy(&wire);
        assert!(
            !wire.contains("CAP END"),
            "no CAP END after the 904, got:\n{wire}"
        );
    }

    // ── execute_command wire formatting ──────────────────────────────────────

    /// Command::Raw strips \r, \n, and \0 to prevent protocol injection.
    #[tokio::test]
    async fn raw_command_strips_injection_chars() {
        let mut buf: Vec<u8> = Vec::new();
        let cmd = Command::Raw("PRIVMSG #ch :hello\r\nEVIL LINE\0".to_string());
        execute_command(&mut buf, cmd, &None, &None, true)
            .await
            .expect("execute_command");

        let wire = String::from_utf8(buf).expect("utf8");
        // Injected \r, inner \n, and \0 must be stripped from the payload.
        // Only the appended CRLF terminator from execute_command itself
        // may remain.
        let payload = wire.trim_end_matches("\r\n");
        assert!(
            !payload.contains('\r'),
            "\\r must be stripped from payload, got:\n{wire:?}"
        );
        assert!(
            !payload.contains('\n'),
            "\\n must be stripped from payload, got:\n{wire:?}"
        );
        assert!(!wire.contains('\0'), "\\0 must be stripped, got:\n{wire:?}");
        // The sanitised content must still be present.
        assert!(
            wire.contains("PRIVMSG #ch :helloEVIL LINE"),
            "sanitised body missing, got:\n{wire}"
        );
    }

    /// Command::Privmsg without a signing key writes a plain
    /// "PRIVMSG <target> :<text>\r\n" line with no tag prefix.
    #[tokio::test]
    async fn privmsg_without_signing_key_is_plain_wire() {
        let mut buf: Vec<u8> = Vec::new();
        let cmd = Command::Privmsg {
            target: "#general".to_string(),
            text: "hello world".to_string(),
            tags: HashMap::new(),
        };
        execute_command(&mut buf, cmd, &None, &None, true)
            .await
            .expect("execute_command");

        let wire = String::from_utf8(buf).expect("utf8");
        assert_eq!(
            wire, "PRIVMSG #general :hello world\r\n",
            "unsigned PRIVMSG must be a bare line, got:\n{wire:?}"
        );
    }

    /// Command::Privmsg with a signing key prepends a @+freeq.at/sig=... tag.
    #[tokio::test]
    async fn privmsg_with_signing_key_adds_sig_tag() {
        use ed25519_dalek::SigningKey;
        use ed25519_dalek::ed25519::signature::rand_core::OsRng;

        let key = SigningKey::generate(&mut OsRng);
        let key_pub = key.verifying_key();
        let did = Some("did:plc:testuser".to_string());

        let mut buf: Vec<u8> = Vec::new();
        let cmd = Command::Privmsg {
            target: "#secret".to_string(),
            text: "signed message".to_string(),
            tags: HashMap::new(),
        };
        execute_command(&mut buf, cmd, &Some(key), &did, true)
            .await
            .expect("execute_command");

        let wire = String::from_utf8(buf).expect("utf8");
        assert!(
            wire.contains("PRIVMSG #secret :signed message"),
            "target and body must be present, got:\n{wire:?}"
        );

        // And the signature verifies against the document a receiver would
        // rebuild from this very line — no clock, no guessing.
        let sent = crate::irc::Message::parse(wire.trim_end()).expect("parses");
        let sig_tag = sent.tags.get("+freeq.at/sig").expect("sig tag");
        let event_id = sent
            .tags
            .get(crate::chatsig::EVENT_ID_TAG)
            .expect("the id the signature covers travels with it");
        let venue = crate::chatsig::channel_venue("#secret");
        crate::chatsig::ChatDoc::message(
            did.as_deref().unwrap(),
            event_id,
            &venue,
            "signed message",
        )
        .verify(sig_tag, &key_pub)
        .expect("signature verifies over the document");
    }

    /// A DM to a resolved DID is signed under the sorted-pair venue, which
    /// both ends and any peer can rebuild. A DM to a bare nick is sent
    /// unsigned: a nick is not a venue, and signing a guess would look like
    /// tampering to whoever checked it.
    #[tokio::test]
    async fn a_dm_is_signed_only_when_the_venue_is_knowable() {
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[5u8; 32]);
        let did = Some("did:plc:sender".to_string());

        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            Command::Privmsg {
                target: "did:plc:peer".to_string(),
                text: "for your eyes only".to_string(),
                tags: HashMap::new(),
            },
            &Some(key.clone()),
            &did,
            true,
        )
        .await
        .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let sent = crate::irc::Message::parse(wire.trim_end()).expect("parses");
        let sig_tag = sent.tags.get("+freeq.at/sig").expect("DM is signed");
        let event_id = sent.tags.get(crate::chatsig::EVENT_ID_TAG).unwrap();
        let venue = crate::chatsig::dm_venue("did:plc:sender", "did:plc:peer");
        crate::chatsig::ChatDoc::message("did:plc:sender", event_id, &venue, "for your eyes only")
            .verify(sig_tag, &key.verifying_key())
            .expect("a DM binds the sorted DID pair");

        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            Command::Privmsg {
                target: "bob".to_string(),
                text: "who are you, really".to_string(),
                tags: HashMap::new(),
            },
            &Some(key),
            &did,
            true,
        )
        .await
        .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        assert_eq!(
            wire, "PRIVMSG bob :who are you, really\r\n",
            "an unresolvable peer means unsigned, not signed-with-a-guess"
        );
    }

    /// A delete and both halves of a reaction are signed over the mutation
    /// document, with the event id the signature covers riding alongside.
    #[tokio::test]
    async fn a_delete_and_a_reaction_are_signed_over_the_mutation_document() {
        use crate::chatsig::Mutation;
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[8u8; 32]);
        let did = "did:plc:mutator";
        let root = "01ROOTMSGID0000000000000BB";

        // (tags as a client sends them, expected kind, expected emoji)
        let cases: Vec<(HashMap<String, String>, Mutation, Option<&str>)> = vec![
            (
                HashMap::from([("+draft/delete".to_string(), root.to_string())]),
                Mutation::Delete,
                None,
            ),
            (
                HashMap::from([
                    ("+react".to_string(), "👍".to_string()),
                    ("+reply".to_string(), root.to_string()),
                ]),
                Mutation::React,
                Some("👍"),
            ),
            (
                HashMap::from([
                    ("+freeq.at/unreact".to_string(), "👍".to_string()),
                    ("+reply".to_string(), root.to_string()),
                ]),
                Mutation::Unreact,
                Some("👍"),
            ),
        ];

        for (tags, kind, emoji) in cases {
            let mut buf: Vec<u8> = Vec::new();
            execute_command(
                &mut buf,
                Command::Tagmsg {
                    target: "#room".to_string(),
                    tags,
                },
                &Some(key.clone()),
                &Some(did.to_string()),
                true,
            )
            .await
            .unwrap();

            let wire = String::from_utf8(buf).unwrap();
            let sent = crate::irc::Message::parse(wire.trim_end()).expect("parses");
            assert_eq!(sent.command, "TAGMSG");
            let sig_tag = sent
                .tags
                .get(crate::sigtag::SIG_TAG)
                .unwrap_or_else(|| panic!("{kind:?} must be signed: {wire}"));
            let event_id = sent
                .tags
                .get(crate::chatsig::EVENT_ID_TAG)
                .expect("the id the signature covers travels with it");

            let venue = crate::chatsig::channel_venue("#room");
            let mut doc = crate::chatsig::ChatDoc::mutation(kind, did, event_id, &venue, root);
            if let Some(emoji) = emoji {
                doc = doc.with_emoji(emoji);
            }
            doc.verify(sig_tag, &key.verifying_key())
                .unwrap_or_else(|e| panic!("{kind:?} signature does not verify: {e}"));
        }
    }

    /// Ephemera stay unsigned: a typing notice asserts nothing durable under
    /// anyone's name, and a signature over a keystroke is noise a verifier
    /// would have to keep forever.
    #[tokio::test]
    async fn ephemeral_tagmsgs_are_not_signed() {
        use ed25519_dalek::SigningKey;

        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            Command::Tagmsg {
                target: "#room".to_string(),
                tags: HashMap::from([("+typing".to_string(), "active".to_string())]),
            },
            &Some(SigningKey::from_bytes(&[8u8; 32])),
            &Some("did:plc:mutator".to_string()),
            true,
        )
        .await
        .unwrap();

        let wire = String::from_utf8(buf).unwrap();
        let sent = crate::irc::Message::parse(wire.trim_end()).expect("parses");
        assert!(!sent.tags.contains_key(crate::sigtag::SIG_TAG), "{wire}");
        assert!(
            !sent.tags.contains_key(crate::chatsig::EVENT_ID_TAG),
            "{wire}"
        );
    }

    /// The gate covers mutations exactly as it covers messages: against a
    /// server that doesn't verify documents, a delete is the line a legacy
    /// client sends.
    #[tokio::test]
    async fn a_mutation_is_unsigned_against_a_server_that_does_not_verify() {
        use ed25519_dalek::SigningKey;

        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            Command::Tagmsg {
                target: "#room".to_string(),
                tags: HashMap::from([(
                    "+draft/delete".to_string(),
                    "01ROOTMSGID0000000000000CC".to_string(),
                )]),
            },
            &Some(SigningKey::from_bytes(&[8u8; 32])),
            &Some("did:plc:mutator".to_string()),
            false,
        )
        .await
        .unwrap();

        assert_eq!(
            String::from_utf8(buf).unwrap(),
            "@+draft/delete=01ROOTMSGID0000000000000CC TAGMSG #room\r\n"
        );
    }

    /// A mutation in a DM to a bare nick has no venue any verifier could
    /// rebuild — so it goes out unsigned rather than signed over a guess,
    /// the same rule messages follow.
    #[tokio::test]
    async fn a_mutation_to_a_bare_nick_is_unsigned() {
        use ed25519_dalek::SigningKey;

        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            Command::Tagmsg {
                target: "bob".to_string(),
                tags: HashMap::from([(
                    "+draft/delete".to_string(),
                    "01ROOTMSGID0000000000000DD".to_string(),
                )]),
            },
            &Some(SigningKey::from_bytes(&[8u8; 32])),
            &Some("did:plc:mutator".to_string()),
            true,
        )
        .await
        .unwrap();

        let wire = String::from_utf8(buf).unwrap();
        let sent = crate::irc::Message::parse(wire.trim_end()).expect("parses");
        assert!(!sent.tags.contains_key(crate::sigtag::SIG_TAG), "{wire}");
    }

    /// The cap is asked for when the server offers it, and not otherwise —
    /// requesting a cap a server never advertised makes it NAK the whole REQ,
    /// which would cost every other capability too.
    #[tokio::test]
    async fn the_signing_cap_is_requested_only_when_the_server_offers_it() {
        async fn requested(advertised: &str) -> String {
            let caps_acked: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
            let msg = Message::parse(&format!(":srv CAP * LS :{advertised}")).unwrap();
            let mut buf: Vec<u8> = Vec::new();
            let mut sasl = false;
            handle_cap_response(&msg, &None, &None, &mut buf, &mut sasl, &caps_acked)
                .await
                .unwrap();
            String::from_utf8(buf).unwrap()
        }

        assert!(
            requested("message-tags server-time freeq.at/msgsig")
                .await
                .contains(MSGSIG_CAP),
            "a server that verifies documents is asked for the cap"
        );
        let legacy = requested("message-tags server-time").await;
        assert!(
            !legacy.contains(MSGSIG_CAP),
            "and one that doesn't advertise it is never asked: {legacy}"
        );
        assert!(
            legacy.contains("message-tags"),
            "the rest still goes: {legacy}"
        );
    }

    /// Against a server that never negotiated `freeq.at/msgsig`, an updated
    /// client is byte-identical to an old one: no signature, no minted id.
    /// That server would strip the signature and re-sign the message itself,
    /// turning our non-repudiable claim into its own attestation — and it
    /// ignores the id while the tag rides on over federation.
    #[tokio::test]
    async fn a_server_that_does_not_verify_documents_gets_no_signature_and_no_id() {
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[7u8; 32]);
        let did = Some("did:plc:gated".to_string());

        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            Command::Privmsg {
                target: "#legacy".to_string(),
                text: "same as it ever was".to_string(),
                tags: HashMap::new(),
            },
            &Some(key.clone()),
            &did,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            "PRIVMSG #legacy :same as it ever was\r\n",
            "a legacy server must see exactly what a legacy client sends"
        );

        // The same send against a server that does verify: signed, with the
        // id the signature covers. Only the cap differs.
        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            Command::Privmsg {
                target: "#legacy".to_string(),
                text: "same as it ever was".to_string(),
                tags: HashMap::new(),
            },
            &Some(key),
            &did,
            true,
        )
        .await
        .unwrap();
        let wire = String::from_utf8(buf).unwrap();
        let sent = crate::irc::Message::parse(wire.trim_end()).expect("parses");
        assert!(sent.tags.contains_key(crate::sigtag::SIG_TAG));
        assert!(sent.tags.contains_key(crate::chatsig::EVENT_ID_TAG));
    }

    /// A tagged send (a reply, a coordination event) is signed too, and the
    /// signature covers the tags — sanitizing one in flight has to break it.
    #[tokio::test]
    async fn a_tagged_message_is_signed_over_its_tags() {
        use ed25519_dalek::SigningKey;

        let key = SigningKey::from_bytes(&[6u8; 32]);
        let did = "did:plc:tagger";
        let mut tags = HashMap::new();
        tags.insert(
            "+reply".to_string(),
            "01ROOTMSGID0000000000000AA".to_string(),
        );
        tags.insert("+freeq.at/event".to_string(), "task_result".to_string());

        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            Command::Privmsg {
                target: "#swarm".to_string(),
                text: "done".to_string(),
                tags,
            },
            &Some(key.clone()),
            &Some(did.to_string()),
            true,
        )
        .await
        .unwrap();

        let wire = String::from_utf8(buf).unwrap();
        let sent = crate::irc::Message::parse(wire.trim_end()).expect("parses");
        let sig_tag = sent.tags.get("+freeq.at/sig").unwrap();
        let event_id = sent.tags.get(crate::chatsig::EVENT_ID_TAG).unwrap();
        let venue = crate::chatsig::channel_venue("#swarm");

        let covered = crate::chatsig::ChatDoc::message(did, event_id, &venue, "done")
            .with_reply("01ROOTMSGID0000000000000AA")
            .with_coord([("+freeq.at/event", "task_result")]);
        covered
            .verify(sig_tag, &key.verifying_key())
            .expect("reply and coordination tags are covered");

        // Drop the coordination tag on the way through: the signature fails,
        // which is the whole point of covering it.
        let sanitized = crate::chatsig::ChatDoc::message(did, event_id, &venue, "done")
            .with_reply("01ROOTMSGID0000000000000AA");
        assert!(sanitized.verify(sig_tag, &key.verifying_key()).is_err());
    }

    // ── JOIN and PART events ──────────────────────────────────────────────────

    /// JOIN from another user emits Event::Joined with correct nick + channel.
    #[tokio::test]
    async fn server_join_emits_joined_event() {
        let (mut server, mut events, _cmd) = start_run_irc("host").await;

        server
            .write_all(b":guest!u@h JOIN #lobby\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Joined { nick, channel, .. } = ev {
                    return Some((nick, channel));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (nick, channel) = got.expect("expected Joined event");
        assert_eq!(nick, "guest");
        assert_eq!(channel, "#lobby");
    }

    /// PART emits Event::Parted with correct nick + channel.
    #[tokio::test]
    async fn server_part_emits_parted_event() {
        let (mut server, mut events, _cmd) = start_run_irc("host2").await;

        server
            .write_all(b":leaver!u@h PART #lobby :bye\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Parted { nick, channel } = ev {
                    return Some((nick, channel));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (nick, channel) = got.expect("expected Parted event");
        assert_eq!(nick, "leaver");
        assert_eq!(channel, "#lobby");
    }

    // ── EOF / disconnect ──────────────────────────────────────────────────────

    /// Closing the server-side of the duplex (EOF) must produce
    /// Event::Disconnected so callers know to reconnect.
    #[tokio::test]
    async fn server_eof_emits_disconnected_event() {
        let (server, mut events, _cmd) = start_run_irc("eof_test").await;

        // Drop the server side → run_irc sees EOF on read.
        drop(server);

        let got_disconnect = tokio::time::timeout(tokio::time::Duration::from_millis(500), async {
            while let Some(ev) = events.recv().await {
                if matches!(ev, Event::Disconnected { .. }) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);

        assert!(got_disconnect, "expected Event::Disconnected on server EOF");
    }

    // ── NICK change ───────────────────────────────────────────────────────────

    /// NICK from another user emits Event::NickChanged with correct
    /// old_nick (parsed from the prefix) and new_nick (from params).
    #[tokio::test]
    async fn server_nick_change_emits_nick_changed_event() {
        let (mut server, mut events, _cmd) = start_run_irc("host").await;

        server
            .write_all(b":alice!u@h NICK :alice2\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::NickChanged { old_nick, new_nick } = ev {
                    return Some((old_nick, new_nick));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (old, new) = got.expect("expected NickChanged event");
        assert_eq!(old, "alice");
        assert_eq!(new, "alice2");
    }

    /// A NICK message whose prefix has no user@host hostmask (bare nick prefix)
    /// must still parse correctly — old_nick from prefix, new_nick from params.
    #[tokio::test]
    async fn server_nick_change_bare_prefix_parses_correctly() {
        let (mut server, mut events, _cmd) = start_run_irc("host2").await;

        // Bare prefix: no "!user@host" component.
        server.write_all(b":bob NICK :robert\r\n").await.unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::NickChanged { old_nick, new_nick } = ev {
                    return Some((old_nick, new_nick));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (old, new) = got.expect("expected NickChanged event with bare prefix");
        assert_eq!(old, "bob");
        assert_eq!(new, "robert");
    }

    // ── QUIT ──────────────────────────────────────────────────────────────────

    /// QUIT emits Event::UserQuit with the correct nick and reason.
    #[tokio::test]
    async fn server_quit_emits_user_quit_event() {
        let (mut server, mut events, _cmd) = start_run_irc("host3").await;

        server
            .write_all(b":bob!u@h QUIT :Gone fishing\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::UserQuit { nick, reason } = ev {
                    return Some((nick, reason));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (nick, reason) = got.expect("expected UserQuit event");
        assert_eq!(nick, "bob");
        assert_eq!(reason, "Gone fishing");
    }

    /// QUIT with no reason parameter must not panic and must emit an empty reason.
    #[tokio::test]
    async fn server_quit_with_no_reason_emits_empty_reason() {
        let (mut server, mut events, _cmd) = start_run_irc("host4").await;

        server.write_all(b":carol!u@h QUIT\r\n").await.unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::UserQuit { nick, reason } = ev {
                    return Some((nick, reason));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (nick, reason) = got.expect("expected UserQuit even without reason");
        assert_eq!(nick, "carol");
        assert_eq!(reason, "", "reason should be empty when param is absent");
    }

    // ── KICK ──────────────────────────────────────────────────────────────────

    /// KICK emits Event::Kicked with channel, kicked nick, kicker, and reason.
    #[tokio::test]
    async fn server_kick_emits_kicked_event() {
        let (mut server, mut events, _cmd) = start_run_irc("host5").await;

        server
            .write_all(b":op!u@h KICK #room victim :no spam\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Kicked {
                    channel,
                    nick,
                    by,
                    reason,
                } = ev
                {
                    return Some((channel, nick, by, reason));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (channel, nick, by, reason) = got.expect("expected Kicked event");
        assert_eq!(channel, "#room");
        assert_eq!(nick, "victim");
        assert_eq!(by, "op");
        assert_eq!(reason, "no spam");
    }

    /// KICK with no reason param must emit an empty reason string, not panic.
    #[tokio::test]
    async fn server_kick_with_no_reason_emits_empty_reason() {
        let (mut server, mut events, _cmd) = start_run_irc("host6").await;

        server
            .write_all(b":op!u@h KICK #room victim\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Kicked { reason, .. } = ev {
                    return Some(reason);
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let reason = got.expect("expected Kicked event without reason");
        assert_eq!(reason, "", "reason should be empty when omitted");
    }

    // ── AWAY ──────────────────────────────────────────────────────────────────

    /// AWAY with a message emits Event::AwayChanged with away_msg = Some(…).
    #[tokio::test]
    async fn server_away_with_message_emits_away_changed() {
        let (mut server, mut events, _cmd) = start_run_irc("host7").await;

        server
            .write_all(b":dave!u@h AWAY :be right back\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::AwayChanged { nick, away_msg } = ev {
                    return Some((nick, away_msg));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (nick, away_msg) = got.expect("expected AwayChanged event");
        assert_eq!(nick, "dave");
        assert_eq!(away_msg.as_deref(), Some("be right back"));
    }

    /// AWAY with no params emits Event::AwayChanged with away_msg = None
    /// (the user is returning from away status).
    #[tokio::test]
    async fn server_away_with_no_message_emits_away_changed_none() {
        let (mut server, mut events, _cmd) = start_run_irc("host8").await;

        server.write_all(b":dave!u@h AWAY\r\n").await.unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::AwayChanged { nick, away_msg } = ev {
                    return Some((nick, away_msg));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (nick, away_msg) = got.expect("expected AwayChanged event for returning user");
        assert_eq!(nick, "dave");
        assert!(
            away_msg.is_none(),
            "away_msg should be None when returning from away"
        );
    }

    // ── MARKREAD (draft/read-marker) ──────────────────────────────────────────

    /// `MARKREAD <target> timestamp=<iso>` emits Event::ReadMarker with the
    /// timestamp parsed out of the `timestamp=` prefix.
    #[tokio::test]
    async fn server_markread_with_timestamp_emits_read_marker() {
        let (mut server, mut events, _cmd) = start_run_irc("rm1").await;

        server
            .write_all(b"MARKREAD #room timestamp=2026-07-02T10:00:00.000Z\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::ReadMarker { target, timestamp } = ev {
                    return Some((target, timestamp));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (target, timestamp) = got.expect("expected ReadMarker event");
        assert_eq!(target, "#room");
        assert_eq!(timestamp.as_deref(), Some("2026-07-02T10:00:00.000Z"));
    }

    /// `MARKREAD <target> *` (no marker set) emits Event::ReadMarker with
    /// timestamp = None.
    #[tokio::test]
    async fn server_markread_star_emits_read_marker_none() {
        let (mut server, mut events, _cmd) = start_run_irc("rm2").await;

        server.write_all(b"MARKREAD #room *\r\n").await.unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::ReadMarker { target, timestamp } = ev {
                    return Some((target, timestamp));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (target, timestamp) = got.expect("expected ReadMarker event");
        assert_eq!(target, "#room");
        assert!(timestamp.is_none(), "star means no marker → None");
    }

    /// The outbound `mark_read` helper writes a well-formed MARKREAD set line.
    #[tokio::test]
    async fn mark_read_writes_markread_set_line() {
        let (mut server, _events, cmd) = start_run_irc("rm3").await;

        // Registration gates outbound commands; send 001 so the queue flushes.
        server
            .write_all(b":srv 001 rm3 :Welcome\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        cmd.send(Command::Raw(
            "MARKREAD #room timestamp=2026-07-02T10:00:00.000Z".to_string(),
        ))
        .await
        .unwrap();

        let mut buf = vec![0u8; 512];
        let mut wire = String::new();
        for _ in 0..5 {
            if let Ok(Ok(n)) = tokio::time::timeout(
                tokio::time::Duration::from_millis(300),
                server.read(&mut buf),
            )
            .await
            {
                wire.push_str(&String::from_utf8_lossy(&buf[..n]));
                if wire.contains("MARKREAD") {
                    break;
                }
            }
        }
        assert!(
            wire.contains("MARKREAD #room timestamp=2026-07-02T10:00:00.000Z"),
            "expected MARKREAD set line in:\n{wire}"
        );
    }

    // ── TOPIC ─────────────────────────────────────────────────────────────────

    /// Live TOPIC change emits Event::TopicChanged with channel, new topic,
    /// and set_by = Some(nick parsed from prefix).
    #[tokio::test]
    async fn server_topic_change_emits_topic_changed_event() {
        let (mut server, mut events, _cmd) = start_run_irc("host9").await;

        server
            .write_all(b":mod!u@h TOPIC #room :New topic here\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::TopicChanged {
                    channel,
                    topic,
                    set_by,
                } = ev
                {
                    return Some((channel, topic, set_by));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (channel, topic, set_by) = got.expect("expected TopicChanged event");
        assert_eq!(channel, "#room");
        assert_eq!(topic, "New topic here");
        assert_eq!(set_by.as_deref(), Some("mod"));
    }

    /// 332 RPL_TOPIC (received on join) emits Event::TopicChanged with
    /// set_by = None (the server doesn't tell us who set it in 332 itself).
    #[tokio::test]
    async fn server_rpl_topic_332_emits_topic_changed_no_setter() {
        let (mut server, mut events, _cmd) = start_run_irc("host10").await;

        // 332 format: :<server> 332 <ournick> <channel> :<topic>
        server
            .write_all(b":srv 332 host10 #room :Welcome to the room\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::TopicChanged {
                    channel,
                    topic,
                    set_by,
                } = ev
                {
                    return Some((channel, topic, set_by));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (channel, topic, set_by) = got.expect("expected TopicChanged from 332");
        assert_eq!(channel, "#room");
        assert_eq!(topic, "Welcome to the room");
        assert!(
            set_by.is_none(),
            "set_by should be None for 332 RPL_TOPIC (no setter in that numeric)"
        );
    }

    // ── INVITE ────────────────────────────────────────────────────────────────

    /// INVITE emits Event::Invited with the channel and the inviter's nick.
    #[tokio::test]
    async fn server_invite_emits_invited_event() {
        let (mut server, mut events, _cmd) = start_run_irc("host11").await;

        // INVITE <target_nick> <channel>
        server
            .write_all(b":alice!u@h INVITE host11 #secret\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Invited { channel, by } = ev {
                    return Some((channel, by));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (channel, by) = got.expect("expected Invited event");
        assert_eq!(channel, "#secret");
        assert_eq!(by, "alice");
    }

    // ── NAMES / 353 ───────────────────────────────────────────────────────────

    /// 353 RPL_NAMREPLY emits Event::Names with the correct channel and nicks.
    #[tokio::test]
    async fn server_353_emits_names_event() {
        let (mut server, mut events, _cmd) = start_run_irc("host12").await;

        // 353 format: :<server> 353 <ournick> = <channel> :<nick1> <nick2> …
        server
            .write_all(b":srv 353 host12 = #room :alice @bob +carol\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Names { channel, nicks } = ev {
                    return Some((channel, nicks));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (channel, nicks) = got.expect("expected Names event");
        assert_eq!(channel, "#room");
        assert_eq!(nicks, vec!["alice", "@bob", "+carol"]);
    }

    // ── TAGMSG dispatch ───────────────────────────────────────────────────────

    /// TAGMSG emits Event::TagMsg with the correct from, target, and tags.
    #[tokio::test]
    async fn server_tagmsg_emits_tag_msg_event() {
        let (mut server, mut events, _cmd) = start_run_irc("host13").await;

        // Tagged TAGMSG: @+react=👍 :alice!u@h TAGMSG #room
        server
            .write_all(b"@+react=\xf0\x9f\x91\x8d :alice!u@h TAGMSG #room\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::TagMsg {
                    from, target, tags, ..
                } = ev
                {
                    return Some((from, target, tags));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (from, target, tags) = got.expect("expected TagMsg event");
        assert_eq!(from, "alice");
        assert_eq!(target, "#room");
        assert_eq!(tags.get("+react").map(|s| s.as_str()), Some("👍"));
    }

    /// A task event arrives as `Event::Act` beside the raw TAGMSG, read once
    /// so a consumer does not have to know the tag names.
    #[tokio::test]
    async fn server_act_tagmsg_emits_an_act_event_beside_the_tagmsg() {
        let (mut server, mut events, _cmd) = start_run_irc("host30").await;

        server
            .write_all(
                b"@+freeq.at/act=handoff;+freeq.at/act-verb=offer;\
+freeq.at/act-title=Cite\\s3\\ssources;+freeq.at/from=did:plc:eliza;\
+freeq.at/eventid=01OFFER :eliza!u@h TAGMSG #room\r\n",
            )
            .await
            .unwrap();
        server.flush().await.unwrap();

        let (mut act, mut raw) = (None, None);
        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                match ev {
                    Event::Act { .. } => act = Some(ev),
                    Event::TagMsg { tags, .. } => raw = Some(tags),
                    _ => {}
                }
                if act.is_some() && raw.is_some() {
                    return;
                }
            }
        })
        .await;

        let Some(Event::Act {
            from,
            target,
            kind,
            verb,
            did,
            task_id,
            fields,
            ..
        }) = act
        else {
            panic!("expected an Act event");
        };
        assert_eq!(from, "eliza");
        assert_eq!(target, "#room");
        assert_eq!(verb, "offer");
        assert_eq!(kind, "handoff");
        assert_eq!(did.as_deref(), Some("did:plc:eliza"));
        // An opener names no other action, so it names itself.
        assert_eq!(task_id, "01OFFER");
        assert_eq!(
            fields.get("act-title").map(String::as_str),
            Some("Cite 3 sources")
        );
        // The raw line still arrives, the way a coordination TAGMSG does.
        let raw = raw.expect("the TAGMSG must still arrive");
        assert_eq!(
            raw.get("+freeq.at/act-verb").map(|s| s.as_str()),
            Some("offer")
        );
    }

    /// Our own event, echoed back by a server that acked `echo-message`, is
    /// one event. Same id, no `time` tag — the live case, where the replay
    /// test below is the history one. Both reach the same sighting check;
    /// this pins the one a sender meets first.
    #[tokio::test]
    async fn our_own_echoed_task_event_is_handed_up_once() {
        let (mut server, mut events, _cmd) = start_run_irc("host32").await;

        let line: &[u8] = b"@+freeq.at/act=handoff;+freeq.at/act-verb=offer;\
+freeq.at/act-title=ship\\sit;+freeq.at/from=did:plc:eliza;\
+freeq.at/eventid=01ECHO :eliza!u@h TAGMSG #room\r\n";
        server.write_all(line).await.unwrap();
        server.write_all(line).await.unwrap();
        // A different event after it, so an empty second sighting cannot be
        // mistaken for one that simply had not arrived yet.
        server
            .write_all(
                b"@+freeq.at/act=handoff;+freeq.at/act-verb=claim;\
+freeq.at/act-id=01ECHO;+freeq.at/from=did:plc:scholar;\
+freeq.at/eventid=01AFTER :scholar!u@h TAGMSG #room\r\n",
            )
            .await
            .unwrap();
        server.flush().await.unwrap();

        let mut seen: Vec<(String, bool)> = Vec::new();
        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Act {
                    event_id, replayed, ..
                } = ev
                {
                    let last = event_id == "01AFTER";
                    seen.push((event_id, replayed));
                    if last {
                        return;
                    }
                }
            }
        })
        .await;

        assert_eq!(
            seen.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            vec!["01ECHO", "01AFTER"],
            "the echo must be handed up once"
        );
        assert!(
            seen.iter().all(|(_, replayed)| !replayed),
            "a line with no time tag is live, not a replay"
        );
    }

    /// The same event twice — a joiner's replay and the history it asks for
    /// next — is one event. The TAGMSG still arrives both times: it is the
    /// line, not the event.
    #[tokio::test]
    async fn an_act_event_seen_twice_is_handed_up_once() {
        let (mut server, mut events, _cmd) = start_run_irc("host31").await;

        let line: &[u8] = b"@time=2026-08-22T10:00:00.000Z;+freeq.at/act=handoff;\
+freeq.at/act-verb=claim;+freeq.at/act-id=01OFFER;+freeq.at/from=did:plc:scholar;\
+freeq.at/eventid=01CLAIM :scholar!u@h TAGMSG #room\r\n";
        server.write_all(line).await.unwrap();
        server.write_all(line).await.unwrap();
        // A second, different event: it must still come through, and it is
        // also what tells us the first one's duplicate was really dropped
        // rather than merely slow.
        server
            .write_all(
                b"@+freeq.at/act=handoff;+freeq.at/act-verb=progress;\
+freeq.at/act-id=01OFFER;+freeq.at/from=did:plc:scholar;\
+freeq.at/eventid=01PROGRESS :scholar!u@h TAGMSG #room\r\n",
            )
            .await
            .unwrap();
        server.flush().await.unwrap();

        let mut seen: Vec<(String, String, bool)> = Vec::new();
        let _ = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Act {
                    event_id,
                    task_id,
                    replayed,
                    ..
                } = ev
                {
                    let last = event_id == "01PROGRESS";
                    seen.push((event_id, task_id, replayed));
                    if last {
                        return;
                    }
                }
            }
        })
        .await;

        assert_eq!(
            seen.iter()
                .map(|(id, _, _)| id.as_str())
                .collect::<Vec<_>>(),
            vec!["01CLAIM", "01PROGRESS"],
            "the replayed claim must be handed up once"
        );
        assert!(seen[0].2, "a line carrying a time tag is a replay");
        assert!(!seen[1].2);
        assert_eq!(seen[1].1, "01OFFER", "a follow-up names its task");
    }

    // ── legacy +freeq.at/multiline \\n normalization ──────────────────────────

    /// PRIVMSG bearing the legacy `+freeq.at/multiline` tag must have its
    /// literal `\n` escape sequences (two chars: backslash + n) replaced with
    /// real newline characters before the Event::Message is emitted.
    #[tokio::test]
    async fn legacy_multiline_tag_normalizes_slash_n_to_newline() {
        let (mut server, mut events, _cmd) = start_run_irc("host14").await;

        // The wire body contains literal \n (backslash + 'n'), not a real newline.
        server
            .write_all(
                b"@+freeq.at/multiline=1 :alice!u@h PRIVMSG #room :line1\\nline2\\nline3\r\n",
            )
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Message { text, .. } = ev {
                    return Some(text);
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let text = got.expect("expected Message event");
        assert_eq!(
            text, "line1\nline2\nline3",
            "legacy \\n escape must be replaced with a real newline"
        );
    }

    /// A PRIVMSG without the `+freeq.at/multiline` tag must NOT have `\n`
    /// sequences replaced — the body should be delivered verbatim.
    #[tokio::test]
    async fn privmsg_without_multiline_tag_preserves_literal_slash_n() {
        let (mut server, mut events, _cmd) = start_run_irc("host15").await;

        server
            .write_all(b":alice!u@h PRIVMSG #room :keep\\nraw\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Message { text, .. } = ev {
                    return Some(text);
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let text = got.expect("expected Message event");
        assert_eq!(
            text, r"keep\nraw",
            "without multiline tag, literal \\n must be preserved"
        );
    }

    // ── extended-join account field ───────────────────────────────────────────

    /// A JOIN tagged with an agent actor class is followed by an
    /// ActorClasses event for the joiner, so a client already in the room
    /// badges it. A human-tagged or untagged JOIN emits none.
    #[tokio::test]
    async fn tagged_join_emits_actor_class_after_joined() {
        let (mut server, mut events, _cmd) = start_run_irc("host16b").await;
        server
            .write_all(b"@+freeq.at/actor-class=human :carol!u@h JOIN #lobby * :Carol\r\n")
            .await
            .unwrap();
        server
            .write_all(b"@+freeq.at/actor-class=agent :bot!u@h JOIN #lobby did:key:z6Mk :Bot\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            let mut seen = Vec::new();
            while let Some(ev) = events.recv().await {
                match ev {
                    Event::Joined { nick, .. } => seen.push(format!("join:{nick}")),
                    Event::ActorClasses { channel, classes } => {
                        for (n, c) in classes {
                            seen.push(format!("class:{channel}:{n}={c}"));
                        }
                        return seen;
                    }
                    _ => {}
                }
            }
            seen
        })
        .await
        .unwrap_or_default();
        assert_eq!(
            got,
            vec!["join:carol", "join:bot", "class:#lobby:bot=agent"]
        );
    }

    /// Extended JOIN with a DID account field emits Event::Joined with
    /// account = Some(did).
    #[tokio::test]
    async fn extended_join_with_did_account_emits_joined_with_account() {
        let (mut server, mut events, _cmd) = start_run_irc("host16").await;

        // extended-join: JOIN <channel> <account> :<realname>
        server
            .write_all(b":alice!u@h JOIN #lobby did:plc:abc123 :Alice Smith\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Joined {
                    nick,
                    channel,
                    account,
                } = ev
                {
                    return Some((nick, channel, account));
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let (nick, channel, account) = got.expect("expected Joined event with account");
        assert_eq!(nick, "alice");
        assert_eq!(channel, "#lobby");
        assert_eq!(
            account.as_deref(),
            Some("did:plc:abc123"),
            "DID account must be present in extended JOIN"
        );
    }

    /// Extended JOIN where account is the unauthenticated sentinel `*` must
    /// emit Event::Joined with account = None.
    #[tokio::test]
    async fn extended_join_with_star_account_emits_joined_no_account() {
        let (mut server, mut events, _cmd) = start_run_irc("host17").await;

        server
            .write_all(b":guest!u@h JOIN #lobby * :Guest User\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(400), async {
            while let Some(ev) = events.recv().await {
                if let Event::Joined { account, .. } = ev {
                    return Some(account);
                }
            }
            None
        })
        .await
        .unwrap_or(None);

        let account = got.expect("expected Joined event");
        assert!(
            account.is_none(),
            "account `*` sentinel must be treated as unauthenticated (None)"
        );
    }
}

#[cfg(test)]
mod did_maps_tests {
    use super::*;

    const BOB: &str = "did:plc:bob";

    #[test]
    fn learn_reports_new_and_changed_bindings_only() {
        let mut m = DidMapsState::default();
        assert!(m.learn("Bob", BOB, false)); // new
        assert!(!m.learn("bob", BOB, false)); // same (case-insensitive nick)
        assert!(m.learn("bob", "did:plc:other", false)); // changed
    }

    #[test]
    fn an_unverified_pairing_does_not_replace_a_verified_one() {
        let mut m = DidMapsState::default();
        assert!(m.learn("bob", BOB, true));
        assert!(!m.learn("bob", "did:plc:other", false));
        assert_eq!(m.wire_target("bob"), BOB);
        // The same pairing again, unverified, keeps it verified.
        assert!(!m.learn("bob", BOB, false));
        assert!(!m.learn("bob", "did:plc:other", false));
        assert_eq!(m.wire_target("bob"), BOB);
    }

    #[test]
    fn a_verified_pairing_replaces_an_unverified_one() {
        let mut m = DidMapsState::default();
        assert!(m.learn("bob", "did:plc:other", false));
        assert!(m.learn("bob", BOB, true));
        assert_eq!(m.wire_target("bob"), BOB);
        // And a later verified pairing replaces that one too.
        assert!(m.learn("bob", "did:plc:third", true));
        assert_eq!(m.wire_target("bob"), "did:plc:third");
    }

    #[test]
    fn a_new_nick_for_a_did_drops_the_pairing_it_replaces() {
        let mut m = DidMapsState::default();
        m.learn("bob", BOB, true);
        assert!(m.learn("robert", BOB, false));
        assert_eq!(m.wire_target("robert"), BOB);
        assert_eq!(
            m.wire_target("bob"),
            "bob",
            "the old nick no longer names the DID"
        );
        // Its verified mark went with it: anyone may pair that nick now.
        assert!(m.learn("bob", "did:plc:other", false));
        assert_eq!(m.wire_target("bob"), "did:plc:other");
    }

    #[test]
    fn a_quit_ends_the_verified_pairing_and_a_rename_keeps_it() {
        let mut m = DidMapsState::default();
        m.learn("bob", BOB, true);
        m.rename("bob", "bobby");
        assert!(!m.learn("bobby", "did:plc:other", false));
        m.forget_nick("bobby");
        assert!(m.learn("bobby", "did:plc:other", false));
    }

    #[test]
    fn learn_display_never_creates_an_addressing_binding() {
        let mut m = DidMapsState::default();
        m.learn_display(BOB, "bob");
        assert_eq!(m.wire_target("bob"), "bob"); // strict: unresolved
        assert_eq!(m.dm_key("bob"), BOB); // loose: display reverse applies
    }

    #[test]
    fn forget_nick_clears_addressing_but_keeps_display() {
        let mut m = DidMapsState::default();
        m.learn("bob", BOB, false);
        m.forget_nick("bob");
        assert_eq!(m.wire_target("bob"), "bob"); // routing must not follow
        assert_eq!(m.dm_key("bob"), BOB); // thread key survives the quit
        assert_eq!(m.did_to_nick.get(BOB).map(String::as_str), Some("bob"));
    }

    #[test]
    fn rename_moves_the_binding() {
        let mut m = DidMapsState::default();
        m.learn("bob", BOB, false);
        m.rename("bob", "bobby");
        assert_eq!(m.wire_target("bobby"), BOB);
        assert_eq!(m.wire_target("bob"), "bob");
        assert_eq!(m.did_to_nick.get(BOB).map(String::as_str), Some("bobby"));
    }

    #[test]
    fn keys_pass_dids_through_and_leave_guests_untouched() {
        let m = DidMapsState::default();
        assert_eq!(m.dm_key(BOB), BOB);
        assert_eq!(m.dm_key("Guest7"), "Guest7"); // no mangling
        assert_eq!(m.wire_target(BOB), BOB);
    }

    // ── task events ──────────────────────────────────────────────────────────

    /// A handle wired to a channel nothing reads from until the test does.
    fn task_handle() -> (ClientHandle, mpsc::Receiver<Command>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        (
            ClientHandle {
                cmd_tx,
                echo_registry: Arc::new(parking_lot::Mutex::new(HashMap::new())),
                caps_acked: Arc::new(parking_lot::Mutex::new(CapsState::default())),
                did_maps: Arc::new(parking_lot::Mutex::new(DidMapsState::default())),
            },
            cmd_rx,
        )
    }

    /// Run one `send_act` against a signing session and return the id it
    /// handed back with the lines it put on the wire.
    async fn sent_act(
        tags: std::collections::HashMap<String, String>,
        human_text: Option<&'static str>,
    ) -> (Result<String>, String) {
        use ed25519_dalek::SigningKey;

        let (handle, mut cmd_rx) = task_handle();
        let sending = tokio::spawn(async move { handle.send_act("#room", tags, human_text).await });
        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            cmd_rx.recv().await.unwrap(),
            &Some(SigningKey::from_bytes(&[7u8; 32])),
            &Some("did:plc:eliza".to_string()),
            true,
        )
        .await
        .expect("the connection survives whatever the caller is told");
        (sending.await.unwrap(), String::from_utf8(buf).unwrap())
    }

    /// A whole session driven through `run_irc`, so a send can be answered.
    ///
    /// Returns the handle to send with, the socket end the "server" writes to
    /// and reads from, and the caps the session negotiated.
    async fn answering_session(caps: &str) -> (ClientHandle, tokio::io::DuplexStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

        let (client_side, mut server_side) = tokio::io::duplex(8192);
        let (event_tx, _event_rx) = mpsc::channel::<Event>(64);
        let (cmd_tx, cmd_rx) = mpsc::channel::<Command>(16);
        let echo_registry: EchoRegistry = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let caps_acked: CapsAcked = Arc::new(parking_lot::Mutex::new(CapsState::default()));
        let did_maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        let handle = ClientHandle {
            cmd_tx,
            echo_registry: echo_registry.clone(),
            caps_acked: caps_acked.clone(),
            did_maps: did_maps.clone(),
        };
        let config = ConnectConfig {
            server_addr: "test".to_string(),
            nick: "tester".to_string(),
            user: "tester".to_string(),
            realname: "tester".to_string(),
            tls: false,
            tls_insecure: false,
            web_token: None,
            websocket_url: None,
            ..Default::default()
        };
        let (reader, writer) = tokio::io::split(client_side);
        tokio::spawn(async move {
            let _ = run_irc(
                BufReader::new(reader),
                writer,
                &config,
                None,
                event_tx,
                cmd_rx,
                mpsc::channel::<Command>(1).0.downgrade(),
                echo_registry,
                caps_acked,
                did_maps,
            )
            .await;
        });

        for line in [
            format!(":srv CAP * LS :{caps}"),
            format!(":srv CAP * ACK :{caps}"),
            ":srv 900 tester :You are now logged in as did:plc:tester".to_string(),
            // The session key is minted here, so a signing session needs it.
            ":srv 903 tester :SASL authentication successful".to_string(),
            ":srv 001 tester :Welcome".to_string(),
        ] {
            server_side
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        // Drain registration chatter so the duplex does not fill.
        let mut drain = vec![0u8; 8192];
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(150),
            server_side.read(&mut drain),
        )
        .await;
        (handle, server_side)
    }

    /// Everything the client has written since the last read, as text.
    async fn wire_since(server_side: &mut tokio::io::DuplexStream, ms: u64) -> String {
        use tokio::io::AsyncReadExt;
        let mut out = Vec::new();
        let mut chunk = vec![0u8; 4096];
        while let Ok(Ok(n)) = tokio::time::timeout(
            std::time::Duration::from_millis(ms),
            server_side.read(&mut chunk),
        )
        .await
        {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// The tags of a task event, for a session that signs.
    fn probe_act_tags() -> std::collections::HashMap<String, String> {
        crate::act::act_tags(
            "handoff",
            "progress",
            Some("01OFFER"),
            "did:plc:tester",
            &[("note", "halfway")],
        )
    }

    const ACT_CAPS: &str = "message-tags server-time echo-message freeq.at/act freeq.at/msgsig";

    /// The line beside a task event says the step happened, so it waits until
    /// the server has said the step is allowed.
    #[tokio::test]
    async fn the_companion_waits_for_the_event_to_be_accepted() {
        use tokio::io::AsyncWriteExt;

        let (handle, mut server) = answering_session(ACT_CAPS).await;
        let sending = tokio::spawn(async move {
            handle
                .send_act("#room", probe_act_tags(), Some("halfway"))
                .await
        });

        let first = wire_since(&mut server, 400).await;
        assert!(
            first.contains("TAGMSG"),
            "the event goes out at once: {first:?}"
        );
        assert!(
            !first.contains("PRIVMSG"),
            "but its line waits for the answer: {first:?}"
        );

        // The server accepts it: our own echo of the event comes back.
        let event = crate::irc::Message::parse(first.lines().next().unwrap()).expect("parses");
        let event_id = event
            .tags
            .get(crate::chatsig::EVENT_ID_TAG)
            .unwrap()
            .clone();
        server
            .write_all(
                format!(
                    "@{}={event_id} :tester!u@h TAGMSG #room\r\n",
                    crate::chatsig::EVENT_ID_TAG
                )
                .as_bytes(),
            )
            .await
            .unwrap();

        let after = wire_since(&mut server, 300).await;
        assert!(
            after.contains("PRIVMSG") && after.contains("halfway"),
            "and follows once the event is accepted: {after:?}"
        );
        sending.await.unwrap().expect("the send succeeded");
    }

    /// A step the server refuses never gets a line: the prose would say a
    /// thing happened that did not, and no card could ever attach to it.
    #[tokio::test]
    async fn a_refused_event_never_writes_its_line() {
        use tokio::io::AsyncWriteExt;

        let (handle, mut server) = answering_session(ACT_CAPS).await;
        let sending = tokio::spawn(async move {
            handle
                .send_act("#room", probe_act_tags(), Some("halfway"))
                .await
        });
        let first = wire_since(&mut server, 200).await;
        assert!(
            first.contains("TAGMSG") && !first.contains("PRIVMSG"),
            "{first:?}"
        );

        server
            .write_all(
                b":srv FAIL TAGMSG ILLEGAL_STEP :That step cannot be taken from the task's current state\r\n",
            )
            .await
            .unwrap();

        let refusal = sending
            .await
            .unwrap()
            .expect_err("the caller is told the step was refused");
        let said = refusal.to_string();
        assert!(
            said.contains("ILLEGAL_STEP"),
            "carrying the server's own code: {said}"
        );
        assert!(
            said.contains("cannot be taken"),
            "and its own sentence: {said}"
        );
        let after = wire_since(&mut server, 200).await;
        assert!(
            !after.contains("PRIVMSG"),
            "and no line is ever written: {after:?}"
        );
    }

    /// A refusal names no event, so the only thing that makes one attributable
    /// is there being a single send it could belong to. A second send waits:
    /// its event stays off the wire until the first is answered, and each line
    /// follows its own event's answer.
    #[tokio::test]
    async fn a_second_send_waits_for_the_first_to_be_answered() {
        use tokio::io::AsyncWriteExt;

        let (handle, mut server) = answering_session(ACT_CAPS).await;
        let first_handle = handle.clone();
        let first = tokio::spawn(async move {
            first_handle
                .send_act("#room", probe_act_tags(), Some("first"))
                .await
        });
        let opened = wire_since(&mut server, 200).await;
        let first_event =
            crate::irc::Message::parse(opened.lines().next().unwrap()).expect("parses");
        let first_id = first_event
            .tags
            .get(crate::chatsig::EVENT_ID_TAG)
            .unwrap()
            .clone();

        // The second is issued while the first still awaits its answer.
        let second = tokio::spawn(async move {
            handle
                .send_act("#room", probe_act_tags(), Some("second"))
                .await
        });
        let while_waiting = wire_since(&mut server, 250).await;
        assert!(
            while_waiting.is_empty(),
            "the second event stays off the wire until the first is settled: {while_waiting:?}"
        );

        // The first is accepted: its line goes out, and the second event follows.
        server
            .write_all(
                format!(
                    "@{}={first_id} :tester!u@h TAGMSG #room\r\n",
                    crate::chatsig::EVENT_ID_TAG
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let released = wire_since(&mut server, 300).await;
        assert!(
            released.contains("PRIVMSG") && released.contains("first"),
            "the first line follows its own answer: {released:?}"
        );
        assert!(
            released.contains("TAGMSG"),
            "and the second event goes out behind it: {released:?}"
        );
        assert!(
            !released.contains("second"),
            "while the second line still waits for its own answer: {released:?}"
        );
        first.await.unwrap().expect("the first send succeeded");

        let second_event = crate::irc::Message::parse(
            released
                .lines()
                .find(|l| l.contains("TAGMSG"))
                .expect("the second event"),
        )
        .expect("parses");
        let second_id = second_event
            .tags
            .get(crate::chatsig::EVENT_ID_TAG)
            .unwrap()
            .clone();
        assert_ne!(second_id, first_id, "a send of its own: {released:?}");

        server
            .write_all(
                format!(
                    "@{}={second_id} :tester!u@h TAGMSG #room\r\n",
                    crate::chatsig::EVENT_ID_TAG
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let after = wire_since(&mut server, 300).await;
        assert!(
            after.contains("PRIVMSG") && after.contains("second"),
            "and the second line follows its own answer: {after:?}"
        );
        second.await.unwrap().expect("the second send succeeded");
    }

    /// A server that answers neither way must not cost the room the line: an
    /// accepted step nobody can see is worse than a late one beside a refusal.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_event_writes_its_line_anyway() {
        let (handle, mut server) = answering_session(ACT_CAPS).await;
        let sending = tokio::spawn(async move {
            handle
                .send_act("#room", probe_act_tags(), Some("halfway"))
                .await
        });
        let first = wire_since(&mut server, 200).await;
        assert!(
            first.contains("TAGMSG") && !first.contains("PRIVMSG"),
            "{first:?}"
        );

        tokio::time::advance(ACT_ANSWER_WINDOW + std::time::Duration::from_secs(1)).await;

        let after = wire_since(&mut server, 200).await;
        assert!(
            after.contains("PRIVMSG") && after.contains("halfway"),
            "the line goes out once the window has passed: {after:?}"
        );
        sending
            .await
            .unwrap()
            .expect("and the caller is not told of a failure");
    }

    /// Without `echo-message` there is no answer to wait for, so both halves
    /// go out together, exactly as they always did.
    #[tokio::test]
    async fn without_the_echo_capability_both_halves_go_out_at_once() {
        let (handle, mut server) =
            answering_session("message-tags server-time freeq.at/act freeq.at/msgsig").await;
        let sending = tokio::spawn(async move {
            handle
                .send_act("#room", probe_act_tags(), Some("halfway"))
                .await
        });

        let wire = wire_since(&mut server, 300).await;
        assert!(wire.contains("TAGMSG"), "{wire:?}");
        assert!(
            wire.contains("PRIVMSG") && wire.contains("halfway"),
            "the line does not wait for an echo that will never come: {wire:?}"
        );
        sending.await.unwrap().expect("the send succeeded");
    }

    /// A caller who asked for no line waits for nothing: the event is the
    /// whole send, and the call returns as soon as it is on the wire.
    #[tokio::test]
    async fn a_send_with_no_line_asked_for_waits_for_nothing() {
        let (handle, mut server) = answering_session(ACT_CAPS).await;
        let sent = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            handle.send_act("#room", probe_act_tags(), Some("")),
        )
        .await
        .expect("the call does not wait on an answer")
        .expect("the event was sent");
        assert!(!sent.is_empty(), "and its id came back");

        let wire = wire_since(&mut server, 200).await;
        assert!(wire.contains("TAGMSG"), "{wire:?}");
        assert!(
            !wire.contains("PRIVMSG"),
            "with no line beside it: {wire:?}"
        );
    }

    /// A kind and a verb this SDK has never heard of go out signed. Nothing in
    /// the send path reads either one — which verbs a kind allows is the rules
    /// file's business, and a new kind needs no code here at all.
    #[tokio::test]
    async fn a_kind_and_verb_the_sdk_never_heard_of_go_out_signed() {
        use ed25519_dalek::SigningKey;

        let tags = crate::act::act_tags(
            "lease",
            "renew",
            Some("01LEASE"),
            "did:plc:eliza",
            &[("term", "30d")],
        );
        let (id, wire) = sent_act(tags, None).await;
        let event_id = id.expect("the event was sent");

        let mut lines = wire.lines();
        let event = crate::irc::Message::parse(lines.next().unwrap()).expect("parses");
        assert_eq!(event.command, "TAGMSG");
        assert_eq!(
            event.tags.get("+freeq.at/act-verb").map(String::as_str),
            Some("renew")
        );
        assert_eq!(
            event.tags.get("+freeq.at/act-term").map(String::as_str),
            Some("30d")
        );
        let sig = event
            .tags
            .get(crate::sigtag::SIG_TAG)
            .unwrap_or_else(|| panic!("a task event is never sent unsigned: {wire}"));
        crate::act::verify_act(
            event.tags.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            &crate::chatsig::channel_venue("#room"),
            &event_id,
            sig,
            &SigningKey::from_bytes(&[7u8; 32]).verifying_key(),
        )
        .expect("the signature verifies over the venue and the id a receiver rebuilds");

        // A verb with no sentence written for it is named, not described.
        let companion = crate::irc::Message::parse(lines.next().unwrap()).expect("parses");
        assert_eq!(
            companion.params,
            vec!["#room".to_string(), "renew".to_string()],
            "{wire}"
        );
    }

    /// With no line asked for, the companion is the one `act_line` writes for
    /// these tags, and it names the action the event is about.
    #[tokio::test]
    async fn no_line_asked_for_sends_the_one_the_tags_deserve() {
        let tags = crate::act::act_tags(
            "handoff",
            "progress",
            Some("01OFFER"),
            "did:plc:eliza",
            &[("note", "halfway")],
        );
        let (id, wire) = sent_act(tags, None).await;
        id.expect("the event was sent");

        let companion = crate::irc::Message::parse(wire.lines().nth(1).unwrap()).expect("parses");
        assert_eq!(companion.command, "PRIVMSG");
        assert_eq!(
            companion.params,
            vec!["#room".to_string(), "progress: halfway".to_string()],
            "{wire}"
        );
        assert_eq!(
            companion.tags.get("+freeq.at/ref").map(String::as_str),
            Some("01OFFER"),
            "a follow-up's companion names the action, not this event: {wire}"
        );
    }

    /// An event naming no task opens one, and names the server it is opened
    /// on as the task's referee, inside the signature; a follow-up names
    /// none, a caller's own name stands under either spelling, and with no
    /// name from a welcome nothing is added.
    #[tokio::test]
    async fn an_opener_names_its_server_as_its_home_inside_the_signature() {
        let opener =
            || crate::act::act_tags("handoff", "offer", None, "did:plc:eliza", &[("title", "t")]);
        let named = |tags: std::collections::HashMap<String, String>, name: Option<&str>| {
            let mut cmd = Command::Act {
                target: "#room".to_string(),
                event_id: crate::chatsig::new_event_id(),
                tags,
                human_text: String::new(),
                done: tokio::sync::oneshot::channel().0,
            };
            name_home(&mut cmd, name);
            let Command::Act { tags, .. } = cmd else {
                unreachable!()
            };
            tags
        };
        let home = |tags: &std::collections::HashMap<String, String>| {
            tags.get("+freeq.at/act-home").cloned()
        };

        assert_eq!(
            home(&named(opener(), Some("irc.example"))).as_deref(),
            Some("did:web:irc.example")
        );
        let follow_up =
            crate::act::act_tags("handoff", "claim", Some("01OFFER"), "did:plc:eliza", &[]);
        assert_eq!(home(&named(follow_up, Some("irc.example"))), None);
        let mut own = opener();
        own.insert("+freeq.at/act-home".into(), "did:web:mine.example".into());
        assert_eq!(
            home(&named(own, Some("irc.example"))).as_deref(),
            Some("did:web:mine.example")
        );
        let mut bare = opener();
        bare.insert("act-home".into(), "did:web:bare.example".into());
        let bare = named(bare, Some("irc.example"));
        assert_eq!(
            (home(&bare), bare.get("act-home").map(String::as_str)),
            (None, Some("did:web:bare.example"))
        );
        // `freeq.at/` is a third spelling of the same field, for both.
        let mut spelled = opener();
        spelled.insert("freeq.at/act-home".into(), "did:web:spelled.example".into());
        assert_eq!(home(&named(spelled, Some("irc.example"))), None);
        let mut follow_up =
            crate::act::act_tags("handoff", "claim", Some("01OFFER"), "did:plc:eliza", &[]);
        let task = follow_up
            .remove("+freeq.at/act-id")
            .expect("names its task");
        follow_up.insert("freeq.at/act-id".into(), task);
        assert_eq!(home(&named(follow_up, Some("irc.example"))), None);
        assert_eq!(home(&named(opener(), None)), None, "no welcome, no name");

        // And the signature covers it.
        let (id, wire) = sent_act(named(opener(), Some("irc.example")), Some("")).await;
        let id = id.expect("the event was sent");
        let event = crate::irc::Message::parse(wire.lines().next().unwrap()).expect("parses");
        assert_eq!(home(&event.tags).as_deref(), Some("did:web:irc.example"));
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        crate::act::verify_act(
            event.tags.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            &crate::chatsig::channel_venue("#room"),
            &id,
            event.tags.get(crate::sigtag::SIG_TAG).unwrap(),
            &key.verifying_key(),
        )
        .expect("the signature covers act-home");
    }

    /// The name is the source of this connection's welcome.
    #[tokio::test]
    async fn an_opener_names_the_server_that_welcomed_this_connection() {
        let (handle, mut server) =
            answering_session("message-tags freeq.at/act freeq.at/msgsig").await;
        let opener = crate::act::act_tags(
            "handoff",
            "offer",
            None,
            "did:plc:tester",
            &[("title", "t")],
        );
        let sending = tokio::spawn(async move { handle.send_act("#room", opener, Some("")).await });
        let wire = wire_since(&mut server, 400).await;
        let event =
            crate::irc::Message::parse(wire.lines().find(|l| l.contains("TAGMSG")).expect("sent"))
                .expect("parses");
        assert_eq!(
            event.tags.get("+freeq.at/act-home").map(String::as_str),
            Some("did:web:srv"),
            "{wire}"
        );
        sending.await.unwrap().expect("sent");
    }

    /// An opener names no action, so its companion names the event itself —
    /// the id every later move will carry.
    #[tokio::test]
    async fn an_openers_companion_names_the_event_it_opened() {
        let tags = crate::act::act_tags(
            "handoff",
            "offer",
            None,
            "did:plc:eliza",
            &[("title", "Cite 3 sources")],
        );
        let (id, wire) = sent_act(tags, None).await;
        let event_id = id.expect("the event was sent");

        let companion = crate::irc::Message::parse(wire.lines().nth(1).unwrap()).expect("parses");
        assert_eq!(
            companion.params,
            vec!["#room".to_string(), "offered: Cite 3 sources".to_string()]
        );
        assert_eq!(
            companion.tags.get("+freeq.at/ref").map(String::as_str),
            Some(event_id.as_str()),
            "{wire}"
        );
    }

    /// A caller who asks for no line gets the event and nothing else; one who
    /// writes their own gets exactly what they wrote.
    #[tokio::test]
    async fn the_caller_decides_whether_a_line_goes_with_it() {
        let tags =
            || crate::act::act_tags("handoff", "accept", Some("01OFFER"), "did:plc:eliza", &[]);

        let (id, silent) = sent_act(tags(), Some("")).await;
        id.expect("the event was sent");
        assert_eq!(silent.lines().count(), 1, "no companion at all: {silent}");
        assert!(silent.starts_with('@'), "{silent}");

        let (id, written) = sent_act(tags(), Some("on it")).await;
        id.expect("the event was sent");
        let companion =
            crate::irc::Message::parse(written.lines().nth(1).unwrap()).expect("parses");
        assert_eq!(
            companion.params,
            vec!["#room".to_string(), "on it".to_string()],
            "{written}"
        );
    }

    /// No key, no event. Every other send here falls back to unsigned; a task
    /// event asserts nothing without a signature, so the caller is told instead.
    #[tokio::test]
    async fn a_task_event_without_a_key_is_refused_and_nothing_is_written() {
        let (handle, mut cmd_rx) = task_handle();
        let sending = tokio::spawn(async move {
            handle
                .send_act(
                    "#room",
                    crate::act::act_tags("handoff", "claim", Some("01OFFER"), "did:plc:x", &[]),
                    None,
                )
                .await
        });

        let mut buf: Vec<u8> = Vec::new();
        execute_command(&mut buf, cmd_rx.recv().await.unwrap(), &None, &None, true)
            .await
            .expect("the connection survives a refusal");
        let refused = sending.await.unwrap().expect_err("no key, no event");
        assert_eq!(refused.to_string(), ACT_UNSIGNABLE);
        assert!(buf.is_empty(), "nothing may reach the wire unsigned");
    }

    /// A session with a key but no account is refused too. The guard names
    /// three cases — no key, no DID, or neither — and a single tuple pattern
    /// answers all three, so this is the arm the two tests either side of it
    /// leave unexercised.
    #[tokio::test]
    async fn a_task_event_from_a_session_with_no_account_is_refused() {
        use ed25519_dalek::SigningKey;

        let (handle, mut cmd_rx) = task_handle();
        let sending = tokio::spawn(async move {
            handle
                .send_act(
                    "#room",
                    crate::act::act_tags("handoff", "claim", Some("01OFFER"), "did:plc:x", &[]),
                    None,
                )
                .await
        });

        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            cmd_rx.recv().await.unwrap(),
            &Some(SigningKey::from_bytes(&[3u8; 32])),
            &None,
            true,
        )
        .await
        .expect("the connection survives a refusal");
        let refused = sending.await.unwrap().expect_err("no account, no event");
        assert_eq!(refused.to_string(), ACT_UNSIGNABLE);
        assert!(buf.is_empty(), "nothing may reach the wire unsigned");
    }

    /// A bare nick has no venue any verifier could rebuild, so it has no task
    /// event either — the same refusal, for the same reason.
    #[tokio::test]
    async fn a_task_event_to_a_nick_we_hold_no_did_for_is_refused() {
        use ed25519_dalek::SigningKey;

        let (handle, mut cmd_rx) = task_handle();
        let sending = tokio::spawn(async move {
            handle
                .send_act(
                    "stranger",
                    crate::act::act_tags("handoff", "claim", Some("01OFFER"), "did:plc:x", &[]),
                    None,
                )
                .await
        });

        let mut buf: Vec<u8> = Vec::new();
        execute_command(
            &mut buf,
            cmd_rx.recv().await.unwrap(),
            &Some(SigningKey::from_bytes(&[9u8; 32])),
            &Some("did:plc:sender".to_string()),
            true,
        )
        .await
        .expect("the connection survives a refusal");
        let refused = sending.await.unwrap().expect_err("no venue, no event");
        assert_eq!(refused.to_string(), ACT_UNSIGNABLE);
        assert!(buf.is_empty(), "nothing may reach the wire unsigned");
    }

    #[test]
    fn dm_key_for_selects_the_peer_end_and_skips_channels() {
        let maps: DidMaps = Arc::new(parking_lot::Mutex::new(DidMapsState::default()));
        maps.lock().learn("bob", BOB, false);
        // Channel → None.
        assert_eq!(dm_key_for(&maps, "me", "bob", "#dev"), None);
        // Incoming: peer is the sender.
        assert_eq!(dm_key_for(&maps, "me", "bob", "me").as_deref(), Some(BOB));
        // Echo of our own send: peer is the target.
        assert_eq!(dm_key_for(&maps, "me", "me", "bob").as_deref(), Some(BOB));
        // Guest peer stays nick-keyed.
        assert_eq!(
            dm_key_for(&maps, "me", "guest9", "me").as_deref(),
            Some("guest9")
        );
    }

    // ── the five old helpers, now act wrappers ────────────────────────────

    /// A signing session whose sends do not wait: the wrappers put two events
    /// on the wire in a row, and `echo-message` would hold each line for an
    /// answer this test never sends.
    const WRAPPER_CAPS: &str = "message-tags server-time freeq.at/act freeq.at/msgsig";

    /// The act TAGMSGs a wrapper wrote, in order.
    fn act_events(wire: &str) -> Vec<crate::irc::Message> {
        wire.lines()
            .filter_map(crate::irc::Message::parse)
            .filter(|m| m.command == "TAGMSG" && m.tags.contains_key("+freeq.at/act"))
            .collect()
    }

    fn tag<'a>(m: &'a crate::irc::Message, name: &str) -> Option<&'a str> {
        m.tags.get(name).map(String::as_str)
    }

    /// `create_task` opens the work as a handoff directed at the sender's own
    /// DID and immediately takes it, and hands back the offer's id — the id
    /// every later move on the task carries.
    #[tokio::test]
    async fn create_task_offers_to_itself_and_accepts() {
        let (handle, mut server) = answering_session(WRAPPER_CAPS).await;
        let task_id = handle
            .create_task("#room", "Build a todo app")
            .await
            .expect("the pair goes out");
        let wire = wire_since(&mut server, 400).await;
        let events = act_events(&wire);
        assert_eq!(events.len(), 2, "an offer and its acceptance: {wire}");

        let offer = &events[0];
        assert_eq!(tag(offer, "+freeq.at/act"), Some("handoff"));
        assert_eq!(tag(offer, "+freeq.at/act-verb"), Some("offer"));
        assert_eq!(tag(offer, "+freeq.at/act-title"), Some("Build a todo app"));
        assert_eq!(
            tag(offer, "+freeq.at/act-to"),
            Some("did:plc:tester"),
            "directed at the sender's own DID: {wire}"
        );
        assert_eq!(tag(offer, "+freeq.at/from"), Some("did:plc:tester"));
        assert_eq!(
            tag(offer, "+freeq.at/act-id"),
            None,
            "an opener names no action — its own id becomes the action's"
        );
        assert_eq!(
            tag(offer, crate::chatsig::EVENT_ID_TAG),
            Some(task_id.as_str()),
            "the returned id is the offer's: {wire}"
        );

        let accept = &events[1];
        assert_eq!(tag(accept, "+freeq.at/act-verb"), Some("accept"));
        assert_eq!(tag(accept, "+freeq.at/act-id"), Some(task_id.as_str()));
        assert_eq!(tag(accept, "+freeq.at/from"), Some("did:plc:tester"));
    }

    /// `update_task` is a `progress` step whose note carries both the phase
    /// and the summary the old payload split into two fields.
    #[tokio::test]
    async fn update_task_reports_progress_with_the_phase_in_the_note() {
        let (handle, mut server) = answering_session(WRAPPER_CAPS).await;
        handle
            .update_task("#room", "01OFFER", "designing", "Chose React")
            .await
            .expect("sent");
        let wire = wire_since(&mut server, 400).await;
        let events = act_events(&wire);
        assert_eq!(events.len(), 1, "{wire}");
        assert_eq!(tag(&events[0], "+freeq.at/act-verb"), Some("progress"));
        assert_eq!(tag(&events[0], "+freeq.at/act-id"), Some("01OFFER"));
        assert_eq!(
            tag(&events[0], "+freeq.at/act-note"),
            Some("designing: Chose React")
        );
    }

    /// `complete_task` completes the action; a result URL rides as the
    /// context the signature covers.
    #[tokio::test]
    async fn complete_task_completes_and_carries_the_result_url_as_context() {
        let (handle, mut server) = answering_session(WRAPPER_CAPS).await;
        handle
            .complete_task("#room", "01OFFER", "shipped", Some("https://e.g/build/9"))
            .await
            .expect("sent");
        let wire = wire_since(&mut server, 400).await;
        let events = act_events(&wire);
        assert_eq!(events.len(), 1, "{wire}");
        assert_eq!(tag(&events[0], "+freeq.at/act-verb"), Some("complete"));
        assert_eq!(tag(&events[0], "+freeq.at/act-id"), Some("01OFFER"));
        assert_eq!(tag(&events[0], "+freeq.at/act-note"), Some("shipped"));
        assert_eq!(
            tag(&events[0], "+freeq.at/act-ctx"),
            Some("https://e.g/build/9")
        );
    }

    /// No URL, no context tag — a `complete` says only what it was given.
    #[tokio::test]
    async fn complete_task_without_a_url_carries_no_context() {
        let (handle, mut server) = answering_session(WRAPPER_CAPS).await;
        handle
            .complete_task("#room", "01OFFER", "shipped", None)
            .await
            .expect("sent");
        let wire = wire_since(&mut server, 400).await;
        let events = act_events(&wire);
        assert_eq!(tag(&events[0], "+freeq.at/act-ctx"), None, "{wire}");
    }

    /// `fail_task` fails the action with the error as its note.
    #[tokio::test]
    async fn fail_task_fails_with_the_error_as_the_note() {
        let (handle, mut server) = answering_session(WRAPPER_CAPS).await;
        handle
            .fail_task("#room", "01OFFER", "Out of memory")
            .await
            .expect("sent");
        let wire = wire_since(&mut server, 400).await;
        let events = act_events(&wire);
        assert_eq!(events.len(), 1, "{wire}");
        assert_eq!(tag(&events[0], "+freeq.at/act-verb"), Some("fail"));
        assert_eq!(tag(&events[0], "+freeq.at/act-id"), Some("01OFFER"));
        assert_eq!(tag(&events[0], "+freeq.at/act-note"), Some("Out of memory"));
    }

    /// Evidence the caller holds the bytes for: the helper hashes them, and
    /// the hash rides beside the reference inside the signature.
    #[tokio::test]
    async fn attach_evidence_hashes_the_bytes_it_is_given() {
        let (handle, mut server) = answering_session(WRAPPER_CAPS).await;
        handle
            .attach_evidence(
                "#room",
                "01OFFER",
                "test_result",
                "12/12 passed",
                Evidence::Bytes {
                    reference: "https://e.g/report.txt",
                    content: b"12/12 passed",
                },
            )
            .await
            .expect("sent");
        let wire = wire_since(&mut server, 400).await;
        let events = act_events(&wire);
        assert_eq!(events.len(), 1, "{wire}");
        assert_eq!(tag(&events[0], "+freeq.at/act-verb"), Some("progress"));
        assert_eq!(tag(&events[0], "+freeq.at/act-id"), Some("01OFFER"));
        assert_eq!(
            tag(&events[0], "+freeq.at/act-note"),
            Some("test_result: 12/12 passed"),
            "the evidence type and its summary keep a home: {wire}"
        );
        assert_eq!(
            tag(&events[0], "+freeq.at/act-ctx"),
            Some("https://e.g/report.txt")
        );
        // sha256 of the bytes, lowercase hex, `sha256:`-prefixed — the form
        // the RFC's examples carry.
        assert_eq!(
            tag(&events[0], "+freeq.at/act-ctx-h"),
            Some(crate::act::ctx_hash(b"12/12 passed").as_str()),
            "{wire}"
        );
    }

    /// A reference nobody could fetch carries the link and no hash — the
    /// external best-effort case, rather than a failed send or a hash over
    /// nothing.
    #[tokio::test]
    async fn attach_evidence_without_content_sends_the_reference_alone() {
        let (handle, mut server) = answering_session(WRAPPER_CAPS).await;
        handle
            .attach_evidence(
                "#room",
                "01OFFER",
                "artifact_link",
                "the built bundle",
                Evidence::Reference("freeq:blob/cap/abc"),
            )
            .await
            .expect("sent");
        let wire = wire_since(&mut server, 400).await;
        let events = act_events(&wire);
        assert_eq!(
            tag(&events[0], "+freeq.at/act-ctx"),
            Some("freeq:blob/cap/abc")
        );
        assert_eq!(tag(&events[0], "+freeq.at/act-ctx-h"), None, "{wire}");
    }

    /// The hash is over the content bytes exactly, and spelled the one way
    /// every reader expects.
    #[test]
    fn the_evidence_hash_is_sha256_over_the_content_bytes() {
        assert_eq!(
            crate::act::ctx_hash(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            crate::act::ctx_hash(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// A wrapper says once per process that it is deprecated, and says which
    /// call replaces it.
    #[test]
    fn a_deprecation_notice_is_written_once() {
        use std::sync::atomic::AtomicBool;
        let fired = AtomicBool::new(false);
        assert!(warn_deprecated_once(&fired, CREATE_TASK_DEPRECATED));
        assert!(
            !warn_deprecated_once(&fired, CREATE_TASK_DEPRECATED),
            "the second call through the same flag says nothing"
        );
    }

    /// Each helper names the call that replaces it.
    #[test]
    fn every_deprecation_notice_names_its_replacement() {
        for notice in [
            CREATE_TASK_DEPRECATED,
            UPDATE_TASK_DEPRECATED,
            COMPLETE_TASK_DEPRECATED,
            FAIL_TASK_DEPRECATED,
            ATTACH_EVIDENCE_DEPRECATED,
        ] {
            assert!(
                notice.contains("send_act") && notice.contains("act_tags"),
                "a notice must name the replacement: {notice}"
            );
            assert!(notice.contains("deprecated"), "{notice}");
        }
    }
}

#[cfg(test)]
mod device_key_tests {
    use super::*;
    use crate::device_key::{DeviceKeyStore, EnrollOutcome, Enrollment, StoredDeviceKey};
    use crate::identity_records::DeviceKeyRecord;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A day before one instant fixed for the test run: a stored key made
    /// then is inside its lifetime, and records built twice match.
    fn created() -> String {
        static NOW: std::sync::LazyLock<chrono::DateTime<chrono::Utc>> =
            std::sync::LazyLock::new(chrono::Utc::now);
        (*NOW - chrono::TimeDelta::days(1)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }

    #[derive(Default)]
    struct MemoryStore {
        key: parking_lot::Mutex<Option<StoredDeviceKey>>,
        saves: parking_lot::Mutex<Vec<StoredDeviceKey>>,
        /// The DID each load and save named.
        dids: parking_lot::Mutex<Vec<String>>,
    }

    impl MemoryStore {
        fn holding(seed: u8, record_uri: Option<&str>) -> Arc<Self> {
            Arc::new(Self {
                key: parking_lot::Mutex::new(Some(StoredDeviceKey {
                    seed: [seed; 32],
                    created_at: created(),
                    record_uri: record_uri.map(str::to_string),
                    refused: false,
                })),
                saves: Default::default(),
                dids: Default::default(),
            })
        }
    }

    impl DeviceKeyStore for MemoryStore {
        fn load(&self, did: &str) -> anyhow::Result<Option<StoredDeviceKey>> {
            self.dids.lock().push(did.to_string());
            Ok(self.key.lock().clone())
        }
        fn save(&self, did: &str, key: &StoredDeviceKey) -> anyhow::Result<()> {
            self.dids.lock().push(did.to_string());
            *self.key.lock() = Some(key.clone());
            self.saves.lock().push(key.clone());
            Ok(())
        }
    }

    struct StubEnrollment {
        outcome: EnrollOutcome,
        calls: parking_lot::Mutex<Vec<(DeviceKeyRecord, String)>>,
        /// Held in front of the answer, for a test that needs one to land
        /// after the connection it was started on has ended.
        gate: Option<Arc<tokio::sync::Notify>>,
    }

    impl StubEnrollment {
        fn answering(outcome: EnrollOutcome) -> Arc<Self> {
            Arc::new(Self {
                outcome,
                calls: Default::default(),
                gate: None,
            })
        }

        fn held(outcome: EnrollOutcome, gate: Arc<tokio::sync::Notify>) -> Arc<Self> {
            Arc::new(Self {
                outcome,
                calls: Default::default(),
                gate: Some(gate),
            })
        }
    }

    impl Enrollment for StubEnrollment {
        fn publish(
            &self,
            record: DeviceKeyRecord,
            signer_public_key: String,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = EnrollOutcome> + Send>> {
            self.calls.lock().push((record, signer_public_key));
            let outcome = self.outcome.clone();
            let gate = self.gate.clone();
            Box::pin(async move {
                if let Some(gate) = gate {
                    gate.notified().await;
                }
                outcome
            })
        }
    }

    struct Connection {
        wire: String,
        events: Vec<Event>,
    }

    impl Connection {
        /// The public key the client registered with `MSGSIG`.
        fn msgsig(&self) -> String {
            self.wire
                .lines()
                .find_map(|l| l.strip_prefix("MSGSIG "))
                .expect("the client registered a key")
                .trim()
                .to_string()
        }

        fn unpublished_events(&self) -> usize {
            self.events
                .iter()
                .filter(|e| matches!(e, Event::SigningKeyUnpublished))
                .count()
        }
    }

    /// One authenticated registration, through `connect_with_stream` over a
    /// loopback socket, against a server that verifies documents:
    /// everything the client wrote and every event it sent.
    async fn connect_once(config: ConnectConfig) -> Connection {
        connect_as(config, "did:plc:tester").await
    }

    /// `connect_once`, signed in as `did`.
    async fn connect_as(config: ConnectConfig, did: &str) -> Connection {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_side = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server_side, _) = listener.accept().await.unwrap();
        let (_handle, mut event_rx) =
            connect_with_stream(EstablishedConnection::Plain(client_side), config, None);

        let caps = format!("sasl message-tags server-time {MSGSIG_CAP}");
        for line in [
            format!(":srv CAP * LS :{caps}"),
            format!(":srv CAP * ACK :{caps}"),
            format!(":srv 900 tester :You are now logged in as {did}"),
            ":srv 903 tester :SASL authentication successful".to_string(),
            ":srv 001 tester :Welcome".to_string(),
        ] {
            server_side
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        let mut wire = Vec::new();
        let mut chunk = vec![0u8; 4096];
        while let Ok(Ok(n)) = tokio::time::timeout(
            std::time::Duration::from_millis(120),
            server_side.read(&mut chunk),
        )
        .await
        {
            if n == 0 {
                break;
            }
            wire.extend_from_slice(&chunk[..n]);
        }
        let mut events = Vec::new();
        while let Ok(Some(event)) =
            tokio::time::timeout(std::time::Duration::from_millis(100), event_rx.recv()).await
        {
            events.push(event);
        }
        Connection {
            wire: String::from_utf8_lossy(&wire).into_owned(),
            events,
        }
    }

    fn config_with(
        store: Option<Arc<MemoryStore>>,
        enrollment: Option<Arc<StubEnrollment>>,
    ) -> ConnectConfig {
        ConnectConfig {
            nick: "tester".to_string(),
            device_key_store: store.map(|s| s as Arc<dyn DeviceKeyStore>),
            enrollment: enrollment.map(|e| e as Arc<dyn Enrollment>),
            device_label: Some("laptop".to_string()),
            ..Default::default()
        }
    }

    fn public_b64(seed: &[u8; 32]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            ed25519_dalek::SigningKey::from_bytes(seed)
                .verifying_key()
                .as_bytes(),
        )
    }

    #[tokio::test]
    async fn a_stored_key_is_presented_on_every_connect() {
        let store = MemoryStore::holding(5, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        let first = connect_once(config_with(Some(store.clone()), None)).await;
        let second = connect_once(config_with(Some(store.clone()), None)).await;
        assert_eq!(first.msgsig(), public_b64(&[5; 32]));
        assert_eq!(second.msgsig(), public_b64(&[5; 32]));
        assert!(store.saves.lock().is_empty());
    }

    #[tokio::test]
    async fn an_empty_store_keeps_the_minted_key() {
        let store = Arc::new(MemoryStore::default());
        let first = connect_once(config_with(Some(store.clone()), None)).await;
        let saved = store.saves.lock().clone();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].record_uri, None);
        assert!(chrono::DateTime::parse_from_rfc3339(&saved[0].created_at).is_ok());
        assert_eq!(first.msgsig(), public_b64(&saved[0].seed));

        let second = connect_once(config_with(Some(store.clone()), None)).await;
        assert_eq!(second.msgsig(), first.msgsig());
        assert_eq!(
            store.saves.lock().len(),
            1,
            "a loaded key is not saved again"
        );
    }

    /// Publishing a device key makes the client's own account stale: the
    /// listing was taken at connect, before the record existed, so without
    /// this the client's own lines wear the origin's verdict for an hour.
    #[tokio::test]
    async fn a_published_enrollment_re_lists_the_clients_own_account() {
        let (lookup, listings, _proofs, base) = lookup_counting_at(repo_holding(&[])).await;
        // The stub answers the origin's key routes with a miss at once.
        let lookup = Arc::new(lookup.with_retry_delays(Vec::new()));
        let kid = crate::sigtag::derive_kid(
            &ed25519_dalek::SigningKey::from_bytes(&[6; 32]).verifying_key(),
        );

        // The listing this connect would have taken: a miss, held for the ttl.
        assert_eq!(lookup.key_for("did:plc:tester", &kid).await.unwrap(), None);
        assert_eq!(listings.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(lookup.key_for("did:plc:tester", &kid).await.unwrap(), None);
        assert_eq!(
            listings.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the hourly rule holds the miss"
        );

        // Without an origin, the connect gives the lookup the loopback
        // default, 127.0.0.1:8080, and the ask after the re-list below would
        // go to whatever listens there.
        lookup.set_default_origin_base(base);
        let store = MemoryStore::holding(6, None);
        let enrollment = StubEnrollment::answering(EnrollOutcome::Published {
            uri: "at://did:plc:tester/at.freeq.deviceKey/3kdevice".to_string(),
        });
        let config = ConnectConfig {
            key_lookup: Some(lookup.clone()),
            ..config_with(Some(store), Some(enrollment.clone()))
        };
        let _conn = connect_once(config).await;
        for _ in 0..100 {
            if enrollment.calls.lock().len() > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(enrollment.calls.lock().len(), 1, "the key was published");

        // The spawned enrollment lists the account at once.
        for _ in 0..100 {
            if listings.load(std::sync::atomic::Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            listings.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the account is listed again once its key is published"
        );
        assert_eq!(lookup.key_for("did:plc:tester", &kid).await.unwrap(), None);
        assert_eq!(
            listings.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the lookup lists nothing more"
        );
    }

    /// A lookup store holding, for did:plc:tester and `seed`'s kid, the
    /// origin server's answer.
    fn vouched_for(seed: u8) -> Arc<crate::key_lookup::MemoryKeyLookupStore> {
        use crate::key_lookup::{CachedKey, FoundKeySnapshot, KeyLookupSnapshot, KeyLookupStore};
        let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
        let snapshot = KeyLookupSnapshot {
            version: crate::key_lookup::SNAPSHOT_VERSION,
            keys: vec![(
                (
                    "did:plc:tester".to_string(),
                    crate::sigtag::derive_kid(&public),
                ),
                CachedKey {
                    other: Some(Some(FoundKeySnapshot {
                        public_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(public.as_bytes()),
                        source: "OriginServer".to_string(),
                        retired_at: None,
                    })),
                    at: chrono::Utc::now().timestamp_millis(),
                },
            )],
            ..Default::default()
        };
        let store = Arc::new(crate::key_lookup::MemoryKeyLookupStore::default());
        store
            .save(&serde_json::to_string(&snapshot).unwrap())
            .unwrap();
        store
    }

    /// A lookup store holding did:plc:tester's records, naming `seed`'s key,
    /// and that key's answer read from them: how the lookup holds a published
    /// key (a records answer is folded from the account's records again).
    fn published_for(seed: u8) -> Arc<crate::key_lookup::MemoryKeyLookupStore> {
        use crate::key_lookup::{CachedKey, KeyLookupSnapshot, KeyLookupStore};
        let key = crate::crypto::PrivateKey::ed25519_from_bytes(&[seed; 32]).unwrap();
        let record = serde_json::to_value(
            crate::identity_records::build_device_record(
                &key,
                "did:plc:tester",
                &(chrono::Utc::now() - chrono::TimeDelta::days(1))
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        let kid = crate::sigtag::derive_kid(
            &ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key(),
        );
        let now = chrono::Utc::now().timestamp_millis();
        let snapshot = KeyLookupSnapshot {
            version: crate::key_lookup::SNAPSHOT_VERSION,
            accounts: vec![("did:plc:tester".to_string(), vec![record])],
            keys: vec![(
                ("did:plc:tester".to_string(), kid),
                CachedKey {
                    other: None,
                    at: now,
                },
            )],
            records: vec![("did:plc:tester".to_string(), now)],
            refreshed: vec![("did:plc:tester".to_string(), now)],
            proven: Vec::new(),
            referees: Vec::new(),
        };
        let store = Arc::new(crate::key_lookup::MemoryKeyLookupStore::default());
        store
            .save(&serde_json::to_string(&snapshot).unwrap())
            .unwrap();
        store
    }

    /// Wait up to a second for `count` to reach `at_least`.
    async fn until_at_least(count: &std::sync::atomic::AtomicUsize, at_least: usize) {
        for _ in 0..100 {
            if count.load(std::sync::atomic::Ordering::SeqCst) >= at_least {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn re_lists_its_own_account_on_connect_when_its_published_key_reads_as_vouched() {
        let (lookup, listings, _) = lookup_counting(repo_holding(&[])).await;
        let lookup = Arc::new(lookup.with_store(vouched_for(5)));
        let store = MemoryStore::holding(5, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        let config = ConnectConfig {
            key_lookup: Some(lookup),
            ..config_with(Some(store), None)
        };
        let _conn = connect_once(config).await;
        until_at_least(&listings, 1).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(
            listings.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "listed once"
        );
    }

    #[tokio::test]
    async fn does_not_re_list_when_its_published_key_reads_as_published_or_its_key_is_not_published()
     {
        let (lookup, listings, _) = lookup_counting(repo_holding(&[])).await;
        let published_lookup = Arc::new(lookup.with_store(published_for(5)));
        let published = MemoryStore::holding(5, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        let config = ConnectConfig {
            key_lookup: Some(published_lookup.clone()),
            ..config_with(Some(published), None)
        };
        let _conn = connect_once(config).await;

        let (lookup, unpublished_listings, _) = lookup_counting(repo_holding(&[])).await;
        let unpublished = MemoryStore::holding(5, None);
        let config = ConnectConfig {
            key_lookup: Some(Arc::new(lookup.with_store(vouched_for(5)))),
            ..config_with(Some(unpublished), None)
        };
        let _conn = connect_once(config).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(listings.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            unpublished_listings.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        // The published key's answer was held, from the records.
        let kid = crate::sigtag::derive_kid(
            &ed25519_dalek::SigningKey::from_bytes(&[5; 32]).verifying_key(),
        );
        assert_eq!(
            published_lookup
                .key_for("did:plc:tester", &kid)
                .await
                .unwrap()
                .map(|f| f.source),
            Some(crate::key_lookup::KeySource::IdentityRecord)
        );
        assert_eq!(
            listings.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "answered from the held records"
        );
    }

    #[tokio::test]
    async fn presents_the_did_keys_own_public_key_on_every_connect() {
        let key = crate::crypto::PrivateKey::ed25519_from_bytes(&[8; 32]).unwrap();
        let did = format!("did:key:{}", key.public_key_multibase());
        let store = crate::device_key::DidKeyDeviceKeyStore::for_did_key(&did, &key)
            .expect("an ed25519 key's own did:key");
        let config = || ConnectConfig {
            device_key_store: Some(store.clone()),
            ..config_with(None, None)
        };
        let first = connect_as(config(), &did).await;
        let second = connect_as(config(), &did).await;
        assert_eq!(first.msgsig(), public_b64(&[8; 32]));
        assert_eq!(second.msgsig(), public_b64(&[8; 32]));
    }

    #[test]
    fn a_did_key_store_is_only_for_the_keys_own_did_key() {
        let key = crate::crypto::PrivateKey::ed25519_from_bytes(&[8; 32]).unwrap();
        let other = crate::crypto::PrivateKey::ed25519_from_bytes(&[9; 32]).unwrap();
        let secp = crate::crypto::PrivateKey::generate_secp256k1();
        let own = format!("did:key:{}", key.public_key_multibase());
        use crate::device_key::DidKeyDeviceKeyStore;
        assert!(DidKeyDeviceKeyStore::for_did_key(&own, &key).is_some());
        assert!(DidKeyDeviceKeyStore::for_did_key("did:web:bot.example.com", &key).is_none());
        assert!(DidKeyDeviceKeyStore::for_did_key("did:plc:avharness0", &key).is_none());
        let others = format!("did:key:{}", other.public_key_multibase());
        assert!(DidKeyDeviceKeyStore::for_did_key(&others, &key).is_none());
        let secps = format!("did:key:{}", secp.public_key_multibase());
        assert!(DidKeyDeviceKeyStore::for_did_key(&secps, &secp).is_none());
    }

    #[tokio::test]
    async fn load_and_save_get_the_signed_in_did() {
        let store = Arc::new(MemoryStore::default());
        let _conn = connect_once(config_with(Some(store.clone()), None)).await;
        let dids = store.dids.lock().clone();
        assert!(!dids.is_empty(), "the store was read and written");
        assert!(
            dids.iter().all(|d| d == "did:plc:tester"),
            "every call names the account: {dids:?}"
        );
    }

    /// A store keeping one key per account, as the apps do.
    #[derive(Default)]
    struct PerAccountStore {
        keys: parking_lot::Mutex<HashMap<String, StoredDeviceKey>>,
    }

    impl DeviceKeyStore for PerAccountStore {
        fn load(&self, did: &str) -> anyhow::Result<Option<StoredDeviceKey>> {
            Ok(self.keys.lock().get(did).cloned())
        }
        fn save(&self, did: &str, key: &StoredDeviceKey) -> anyhow::Result<()> {
            self.keys.lock().insert(did.to_string(), key.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn two_accounts_on_one_store_get_two_keys() {
        let store = Arc::new(PerAccountStore::default());
        let config = || ConnectConfig {
            device_key_store: Some(store.clone() as Arc<dyn DeviceKeyStore>),
            ..config_with(None, None)
        };
        let alice = connect_as(config(), "did:plc:alice").await;
        let bob = connect_as(config(), "did:plc:bob").await;
        let alice_again = connect_as(config(), "did:plc:alice").await;
        assert_ne!(alice.msgsig(), bob.msgsig(), "a key per account");
        assert_eq!(alice_again.msgsig(), alice.msgsig(), "each kept");
        assert_eq!(store.keys.lock().len(), 2);
    }

    #[tokio::test]
    async fn reads_no_store_before_sasl_names_the_account() {
        let store = Arc::new(MemoryStore::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_side = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (_handle, _events) = connect_with_stream(
            EstablishedConnection::Plain(client_side),
            config_with(Some(store.clone()), None),
            None,
        );
        let caps = format!("sasl message-tags server-time {MSGSIG_CAP}");
        for line in [
            format!(":srv CAP * LS :{caps}"),
            format!(":srv CAP * ACK :{caps}"),
            ":srv 900 tester :You are now logged in as did:plc:tester".to_string(),
        ] {
            server
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(store.dids.lock().is_empty(), "nothing read before 903");
        server
            .write_all(b":srv 903 tester :SASL authentication successful\r\n")
            .await
            .unwrap();
        for _ in 0..100 {
            if !store.dids.lock().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            store.dids.lock().first().map(String::as_str),
            Some("did:plc:tester")
        );
    }

    const EXPIRED: &str = ":srv FAIL MSGSIG KEY_EXPIRED :This device's signing key has expired. Sign in again to continue.";

    /// A registered connection kept open: the server's side of the socket,
    /// the events, and the client's handle.
    struct Live {
        server: TcpStream,
        events: mpsc::Receiver<Event>,
        _handle: ClientHandle,
    }

    /// `connect_once`'s registration, left open for the test to go on.
    async fn connect_live(config: ConnectConfig) -> Live {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_side = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let (handle, events) =
            connect_with_stream(EstablishedConnection::Plain(client_side), config, None);
        let caps = format!("sasl message-tags server-time {MSGSIG_CAP}");
        for line in [
            format!(":srv CAP * LS :{caps}"),
            format!(":srv CAP * ACK :{caps}"),
            ":srv 900 tester :You are now logged in as did:plc:tester".to_string(),
            ":srv 903 tester :SASL authentication successful".to_string(),
            ":srv 001 tester :Welcome".to_string(),
        ] {
            server
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Live {
            server,
            events,
            _handle: handle,
        }
    }

    impl Live {
        async fn send(&mut self, line: &str) {
            self.server
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
        }

        /// Everything the client has written and not been read yet.
        async fn drain(&mut self) -> String {
            let mut wire = Vec::new();
            let mut chunk = vec![0u8; 4096];
            while let Ok(Ok(n)) = tokio::time::timeout(
                std::time::Duration::from_millis(120),
                self.server.read(&mut chunk),
            )
            .await
            {
                if n == 0 {
                    break;
                }
                wire.extend_from_slice(&chunk[..n]);
            }
            String::from_utf8_lossy(&wire).into_owned()
        }

        /// The refused key's sentence, as the app would hear it.
        async fn key_refused(&mut self) -> String {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    if let Some(Event::SigningKeyRefused { reason }) = self.events.recv().await {
                        return reason;
                    }
                }
            })
            .await
            .expect("a refused key")
        }
    }

    #[tokio::test]
    async fn marks_its_stored_key_refused_on_key_expired_before_the_app_hears_of_it() {
        let store = MemoryStore::holding(5, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        let mut live = connect_live(config_with(Some(store.clone()), None)).await;
        live.send(EXPIRED).await;
        let heard = live.key_refused().await;
        assert!(EXPIRED.ends_with(&format!(":{heard}")), "{heard}");
        let kept = store.key.lock().clone().unwrap();
        assert!(kept.refused, "marked before the notice went out");
        assert_eq!(kept.seed, [5; 32], "the same key, marked");
        assert_eq!(
            kept.record_uri.as_deref(),
            Some("at://did:plc:tester/at.freeq.deviceKey/3k")
        );
    }

    const RETIRED: &str = ":srv FAIL MSGSIG KEY_RETIRED :This device was signed out from another device. Sign in again to continue.";

    #[tokio::test]
    async fn marks_its_stored_key_refused_on_key_retired_and_only_a_fresh_sign_in_replaces_it() {
        let store = MemoryStore::holding(5, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        let mut live = connect_live(config_with(Some(store.clone()), None)).await;
        live.send(RETIRED).await;
        let heard = live.key_refused().await;
        assert!(RETIRED.ends_with(&format!(":{heard}")), "{heard}");
        let kept = store.key.lock().clone().unwrap();
        assert!(kept.refused, "marked before the notice went out");
        assert_eq!(kept.seed, [5; 32], "the same key, marked");
        drop(live);

        let again = connect_once(config_with(Some(store.clone()), None)).await;
        assert_eq!(
            again.msgsig(),
            public_b64(&[5; 32]),
            "a reconnect presents it still"
        );

        // The account still lists the key as live: the mark alone replaces it.
        let (lookup, listings, _, base) = lookup_counting_at(repo_holding(&[record_for(5)])).await;
        lookup.set_default_origin_base(base);
        let config = ConnectConfig {
            fresh_sign_in: true,
            key_lookup: Some(Arc::new(lookup)),
            ..config_with(Some(store.clone()), None)
        };
        let next = connect_once(config).await;
        assert_ne!(next.msgsig(), public_b64(&[5; 32]));
        assert_eq!(
            next.msgsig(),
            public_b64(&store.key.lock().clone().unwrap().seed)
        );
        assert_eq!(
            listings.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the account was not read"
        );
    }

    /// A store whose first read fails, so the connect signs with a session key.
    struct FailingFirstLoad {
        inner: Arc<MemoryStore>,
        loads: std::sync::atomic::AtomicUsize,
    }

    impl DeviceKeyStore for FailingFirstLoad {
        fn load(&self, did: &str) -> anyhow::Result<Option<StoredDeviceKey>> {
            if self.loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                anyhow::bail!("store unavailable");
            }
            self.inner.load(did)
        }
        fn save(&self, did: &str, key: &StoredDeviceKey) -> anyhow::Result<()> {
            self.inner.save(did, key)
        }
    }

    #[tokio::test]
    async fn leaves_its_stored_key_unmarked_when_key_expired_refuses_a_session_key_it_fell_back_to()
    {
        let inner = MemoryStore::holding(5, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        let store = Arc::new(FailingFirstLoad {
            inner: inner.clone(),
            loads: Default::default(),
        });
        let config = ConnectConfig {
            device_key_store: Some(store as Arc<dyn DeviceKeyStore>),
            ..config_with(None, None)
        };
        let mut live = connect_live(config).await;
        live.send(EXPIRED).await;
        live.key_refused().await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!inner.key.lock().clone().unwrap().refused);
        assert!(inner.saves.lock().is_empty());
    }

    #[tokio::test]
    async fn presents_a_new_key_at_the_next_fresh_sign_in_after_key_expired_whatever_its_dates() {
        let store = MemoryStore::holding(5, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        let mut live = connect_live(config_with(Some(store.clone()), None)).await;
        live.send(EXPIRED).await;
        live.key_refused().await;
        drop(live);

        let config = ConnectConfig {
            fresh_sign_in: true,
            ..config_with(Some(store.clone()), None)
        };
        let next = connect_once(config).await;
        assert_ne!(next.msgsig(), public_b64(&[5; 32]));
        let replaced = store.key.lock().clone().unwrap();
        assert_ne!(replaced.seed, [5; 32]);
        assert_eq!(next.msgsig(), public_b64(&replaced.seed));
        assert!(!replaced.refused);
        assert_eq!(replaced.record_uri, None);
    }

    #[tokio::test]
    async fn keeps_a_refused_key_on_a_reconnect() {
        let store = MemoryStore::holding(5, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        store.key.lock().as_mut().unwrap().refused = true;
        let again = connect_once(config_with(Some(store.clone()), None)).await;
        assert_eq!(
            again.msgsig(),
            public_b64(&[5; 32]),
            "only a fresh sign-in replaces it"
        );
        assert!(store.saves.lock().is_empty());
    }

    /// `created()` moved back past the key lifetime.
    fn past_its_lifetime() -> String {
        (chrono::Utc::now() - chrono::TimeDelta::days(91))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }

    #[tokio::test]
    async fn replaces_a_stored_key_past_its_lifetime_at_a_fresh_sign_in() {
        // Made 91 days ago: past its lifetime by its own date, with nothing
        // read from the account to say so.
        let store = MemoryStore::holding(5, Some("at://did:plc:tester/at.freeq.deviceKey/3o"));
        store.key.lock().as_mut().unwrap().created_at = past_its_lifetime();
        let config = ConnectConfig {
            fresh_sign_in: true,
            ..config_with(Some(store.clone()), None)
        };
        let conn = connect_once(config).await;
        assert_ne!(conn.msgsig(), public_b64(&[5; 32]));
        assert_ne!(store.key.lock().clone().unwrap().seed, [5; 32]);
    }

    #[tokio::test]
    async fn does_not_publish_a_key_past_its_lifetime() {
        let store = MemoryStore::holding(6, None);
        store.key.lock().as_mut().unwrap().created_at = past_its_lifetime();
        let enrollment = StubEnrollment::answering(EnrollOutcome::Published {
            uri: "at://did:plc:tester/at.freeq.deviceKey/3kdevice".to_string(),
        });
        let _conn = connect_once(config_with(Some(store.clone()), Some(enrollment.clone()))).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(enrollment.calls.lock().is_empty());
        assert_eq!(store.key.lock().clone().unwrap().record_uri, None);
    }

    /// An enrollment that runs `meanwhile` while its write is out, then
    /// answers published.
    struct EnrollmentMeanwhile {
        uri: String,
        meanwhile: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl Enrollment for EnrollmentMeanwhile {
        fn publish(
            &self,
            _record: DeviceKeyRecord,
            _signer_public_key: String,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = EnrollOutcome> + Send>> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(meanwhile) = self.meanwhile.lock().take() {
                meanwhile();
            }
            let uri = self.uri.clone();
            Box::pin(async move { EnrollOutcome::Published { uri } })
        }
    }

    async fn publish_while(store: Arc<MemoryStore>, meanwhile: impl FnOnce() + Send + 'static) {
        let enrollment = Arc::new(EnrollmentMeanwhile {
            uri: "at://did:plc:tester/at.freeq.deviceKey/3kdevice".to_string(),
            meanwhile: parking_lot::Mutex::new(Some(Box::new(meanwhile))),
            calls: Default::default(),
        });
        let config = ConnectConfig {
            enrollment: Some(enrollment.clone() as Arc<dyn Enrollment>),
            ..config_with(Some(store), None)
        };
        let _conn = connect_once(config).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(
            enrollment.calls.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn the_enrollment_save_keeps_a_refused_mark_set_meanwhile() {
        let store = MemoryStore::holding(6, None);
        let marking = store.clone();
        publish_while(store.clone(), move || {
            marking.key.lock().as_mut().unwrap().refused = true;
        })
        .await;
        let kept = store.key.lock().clone().unwrap();
        assert!(kept.refused, "the mark stands");
        assert_eq!(
            kept.record_uri.as_deref(),
            Some("at://did:plc:tester/at.freeq.deviceKey/3kdevice")
        );
    }

    #[tokio::test]
    async fn the_enrollment_gives_no_uri_to_a_key_replaced_meanwhile() {
        let store = MemoryStore::holding(6, None);
        let replacing = store.clone();
        publish_while(store.clone(), move || {
            let mut held = replacing.key.lock();
            let key = held.as_mut().unwrap();
            key.seed = [9; 32];
        })
        .await;
        let kept = store.key.lock().clone().unwrap();
        assert_eq!(kept.seed, [9; 32]);
        assert_eq!(
            kept.record_uri, None,
            "the new key does not read as published"
        );
    }

    /// Every `MSGSIG` line of a wire, the key alone.
    fn registered_keys(wire: &str) -> Vec<&str> {
        wire.lines()
            .filter_map(|l| l.strip_prefix("MSGSIG "))
            .map(str::trim)
            .collect()
    }

    #[tokio::test]
    async fn a_published_key_is_registered_again() {
        let store = MemoryStore::holding(6, None);
        let enrollment = StubEnrollment::answering(EnrollOutcome::Published {
            uri: "at://did:plc:tester/at.freeq.deviceKey/3kdevice".to_string(),
        });
        let conn = connect_once(config_with(Some(store), Some(enrollment))).await;
        assert_eq!(
            registered_keys(&conn.wire),
            vec![public_b64(&[6; 32]), public_b64(&[6; 32])],
            "one at 001, one after the publish, the key it presented"
        );
    }

    #[tokio::test]
    async fn a_key_whose_publish_failed_is_not_registered_again() {
        let store = MemoryStore::holding(6, None);
        let enrollment = StubEnrollment::answering(EnrollOutcome::Failed("no".to_string()));
        let conn = connect_once(config_with(Some(store), Some(enrollment))).await;
        assert_eq!(registered_keys(&conn.wire), vec![public_b64(&[6; 32])]);
    }

    #[tokio::test]
    async fn a_publish_answered_after_its_connection_ended_registers_nothing() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let store = MemoryStore::holding(6, None);
        let enrollment = StubEnrollment::held(
            EnrollOutcome::Published {
                uri: "at://did:plc:tester/at.freeq.deviceKey/3kdevice".to_string(),
            },
            gate.clone(),
        );
        let first = connect_once(config_with(Some(store.clone()), Some(enrollment.clone()))).await;
        assert_eq!(registered_keys(&first.wire), vec![public_b64(&[6; 32])]);
        assert_eq!(enrollment.calls.lock().len(), 1, "the publish is out");

        // The first connection has ended; another is up when its answer lands.
        let mut live = connect_live(config_with(Some(store), None)).await;
        gate.notify_one();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let wire = live.drain().await;
        assert_eq!(
            registered_keys(&wire),
            vec![public_b64(&[6; 32])],
            "only the new connection's own: {wire}"
        );
    }

    #[tokio::test]
    async fn a_published_key_is_saved_with_its_uri() {
        let uri = "at://did:plc:tester/at.freeq.deviceKey/3kdevice";
        let store = MemoryStore::holding(6, None);
        let enrollment = StubEnrollment::answering(EnrollOutcome::Published {
            uri: uri.to_string(),
        });
        let conn = connect_once(config_with(Some(store.clone()), Some(enrollment.clone()))).await;

        let key = crate::crypto::PrivateKey::ed25519_from_bytes(&[6; 32]).unwrap();
        let calls = enrollment.calls.lock().clone();
        assert_eq!(calls.len(), 1);
        let (record, signer) = &calls[0];
        assert_eq!(signer, &key.public_key_multibase());
        assert_eq!(
            record,
            &crate::identity_records::build_device_record(
                &key,
                "did:plc:tester",
                &created(),
                Some("laptop")
            )
            .unwrap()
        );
        assert_eq!(
            store.saves.lock().clone(),
            vec![StoredDeviceKey {
                seed: [6; 32],
                created_at: created(),
                record_uri: Some(uri.to_string()),
                refused: false,
            }]
        );
        assert_eq!(conn.unpublished_events(), 0);

        connect_once(config_with(Some(store.clone()), Some(enrollment.clone()))).await;
        assert_eq!(
            enrollment.calls.lock().len(),
            1,
            "a published key is not sent again"
        );
    }

    #[tokio::test]
    async fn needs_sign_in_is_reported_once_per_connection() {
        let store = MemoryStore::holding(7, None);
        let enrollment = StubEnrollment::answering(EnrollOutcome::NeedsSignIn);
        let first = connect_once(config_with(Some(store.clone()), Some(enrollment.clone()))).await;
        assert_eq!(first.unpublished_events(), 1);
        assert_eq!(
            first.msgsig(),
            public_b64(&[7; 32]),
            "the key is still used"
        );
        let second = connect_once(config_with(Some(store.clone()), Some(enrollment.clone()))).await;
        assert_eq!(second.unpublished_events(), 1);
        assert_eq!(enrollment.calls.lock().len(), 2);
        assert!(store.saves.lock().is_empty());
    }

    #[tokio::test]
    async fn a_failed_publish_is_retried_on_the_next_connect_without_an_event() {
        let store = MemoryStore::holding(8, None);
        let enrollment = StubEnrollment::answering(EnrollOutcome::Failed("502".to_string()));
        let first = connect_once(config_with(Some(store.clone()), Some(enrollment.clone()))).await;
        let second = connect_once(config_with(Some(store.clone()), Some(enrollment.clone()))).await;
        assert_eq!(first.unpublished_events() + second.unpublished_events(), 0);
        assert_eq!(enrollment.calls.lock().len(), 2);
        assert!(store.saves.lock().is_empty());
    }

    /// `hours` before one instant fixed for the test run, so records built
    /// twice match and a key made then is inside its lifetime now.
    fn hours_ago(hours: i64) -> String {
        static NOW: std::sync::LazyLock<chrono::DateTime<chrono::Utc>> =
            std::sync::LazyLock::new(chrono::Utc::now);
        (*NOW - chrono::TimeDelta::hours(hours))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }

    /// When the tester's keys were made.
    fn made() -> String {
        hours_ago(48)
    }

    /// When a retirement of one of them was written.
    fn retired() -> String {
        hours_ago(24)
    }

    fn record_for(seed: u8) -> serde_json::Value {
        let key = crate::crypto::PrivateKey::ed25519_from_bytes(&[seed; 32]).unwrap();
        serde_json::to_value(
            crate::identity_records::build_device_record(&key, "did:plc:tester", &made(), None)
                .unwrap(),
        )
        .unwrap()
    }

    fn retirement_of(seed: u8) -> serde_json::Value {
        let key = crate::crypto::PrivateKey::ed25519_from_bytes(&[seed; 32]).unwrap();
        let kid = crate::sigtag::derive_kid(
            &ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key(),
        );
        serde_json::to_value(
            crate::identity_records::build_device_retirement(
                &key,
                "did:plc:tester",
                &kid,
                &retired(),
            )
            .unwrap(),
        )
        .unwrap()
    }

    /// The tester's repository holding `records`, each with its proof.
    fn repo_holding(records: &[serde_json::Value]) -> crate::test_support::StubRepo {
        let mut repo = crate::test_support::StubRepo::new("did:plc:tester");
        for record in records {
            repo.add(crate::identity_records::DEVICE_KEY_TYPE, record);
        }
        repo
    }

    /// A key lookup whose PDS, on a loopback port, answers from `repo`, and a
    /// count of the listings it answered.
    async fn lookup_listing(
        repo: crate::test_support::StubRepo,
    ) -> (
        crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (lookup, hits, _) = lookup_counting(repo).await;
        (lookup, hits)
    }

    /// `lookup_listing`, with a count of the proofs it answered as well.
    async fn lookup_counting(
        repo: crate::test_support::StubRepo,
    ) -> (
        crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let (lookup, hits, proofs, _) = lookup_counting_at(repo).await;
        (lookup, hits, proofs)
    }

    /// `lookup_counting`, with the stub PDS's base URL as well: an origin
    /// that answers 404 on the key routes, for a test that connects, so the
    /// lookup does not take the loopback default, where nothing listens.
    async fn lookup_counting_at(
        repo: crate::test_support::StubRepo,
    ) -> (
        crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::atomic::AtomicUsize>,
        String,
    ) {
        use axum::response::IntoResponse;
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        let proofs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let proof_counter = proofs.clone();
        let repo = Arc::new(parking_lot::Mutex::new(repo));
        let answering = repo.clone();
        let router = axum::Router::new().fallback(
            move |uri: axum::http::Uri,
                  axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>| {
                if uri.path() == "/xrpc/com.atproto.repo.listRecords" {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                if uri.path() == "/xrpc/com.atproto.sync.getRecord" {
                    proof_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                let answer = answering.lock().respond(uri.path(), &q);
                async move {
                    match answer {
                        Some((status, content_type, body)) => (
                            axum::http::StatusCode::from_u16(status).unwrap(),
                            [("content-type", content_type)],
                            body,
                        )
                            .into_response(),
                        None => axum::http::StatusCode::NOT_FOUND.into_response(),
                    }
                }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let doc = repo.lock().document(&base);
        let resolver = crate::did::DidResolver::static_map(HashMap::from([(
            "did:plc:tester".to_string(),
            doc,
        )]));
        let lookup = crate::key_lookup::KeyLookup::new(
            crate::identity_records::RecordReader::new(
                resolver,
                freeq_oauth::SharedClient(reqwest::Client::new()),
            ),
            None,
            std::time::Duration::from_secs(3600),
        );
        (lookup, hits, proofs, base)
    }

    #[tokio::test]
    async fn a_forged_retirement_does_not_replace_the_key_and_a_genuine_one_does() {
        // Signed by the key itself, so it passes every record check but the
        // proof, which commits to a different record at its path.
        let mut forged = repo_holding(&[record_for(13)]);
        forged.add_forged(
            crate::identity_records::DEVICE_KEY_TYPE,
            &retirement_of(13),
            &record_for(13),
        );
        let (lookup, _) = lookup_listing(forged).await;
        let store = MemoryStore::holding(13, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        replace_retired_device_key(true, Some(store.as_ref()), &lookup, "did:plc:tester").await;
        assert!(
            store.saves.lock().is_empty(),
            "a retirement the repository does not hold changes nothing"
        );

        let (lookup, _) = lookup_listing(repo_holding(&[record_for(13), retirement_of(13)])).await;
        let store = MemoryStore::holding(13, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        replace_retired_device_key(true, Some(store.as_ref()), &lookup, "did:plc:tester").await;
        assert_eq!(
            store.saves.lock().len(),
            1,
            "a genuine retirement replaces the key"
        );
    }

    #[tokio::test]
    async fn after_a_new_sign_in_a_retired_key_is_replaced_and_a_live_one_kept() {
        let (lookup, _) = lookup_listing(repo_holding(&[
            record_for(11),
            retirement_of(11),
            record_for(12),
        ]))
        .await;

        let retired = MemoryStore::holding(11, Some("at://did:plc:tester/at.freeq.deviceKey/3old"));
        replace_retired_device_key(true, Some(retired.as_ref()), &lookup, "did:plc:tester").await;
        let saved = retired.saves.lock().clone();
        assert_eq!(saved.len(), 1, "the retired key is replaced");
        assert_ne!(saved[0].seed, [11; 32]);
        assert_eq!(
            saved[0].record_uri, None,
            "the new key is not yet published"
        );
        assert!(chrono::DateTime::parse_from_rfc3339(&saved[0].created_at).is_ok());

        let live = MemoryStore::holding(12, Some("at://did:plc:tester/at.freeq.deviceKey/3live"));
        replace_retired_device_key(true, Some(live.as_ref()), &lookup, "did:plc:tester").await;
        assert!(live.saves.lock().is_empty(), "a live key is kept");
    }

    #[tokio::test]
    async fn after_a_new_sign_in_a_retirement_dated_ahead_of_the_clock_replaces_the_key() {
        let ahead = (chrono::Utc::now() + chrono::TimeDelta::hours(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let records = [record_for(15), retirement_by(15, 15, &ahead)];
        let (lookup, _) = lookup_listing(repo_holding(&records)).await;
        let store = MemoryStore::holding(15, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        replace_retired_device_key(true, Some(store.as_ref()), &lookup, "did:plc:tester").await;
        assert_eq!(store.saves.lock().len(), 1, "the key is replaced");
    }

    /// A retirement of `target`'s key signed by `signer`'s, dated `at`.
    fn retirement_by(signer: u8, target: u8, at: &str) -> serde_json::Value {
        let key = crate::crypto::PrivateKey::ed25519_from_bytes(&[signer; 32]).unwrap();
        let kid = crate::sigtag::derive_kid(
            &ed25519_dalek::SigningKey::from_bytes(&[target; 32]).verifying_key(),
        );
        serde_json::to_value(
            crate::identity_records::build_device_retirement(&key, "did:plc:tester", &kid, at)
                .unwrap(),
        )
        .unwrap()
    }

    /// Key 11's record and 49 other keys' records.
    fn fifty_keys() -> Vec<serde_json::Value> {
        std::iter::once(11)
            .chain(100..149)
            .map(record_for)
            .collect()
    }

    fn count(counter: &std::sync::atomic::AtomicUsize) -> usize {
        counter.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[tokio::test]
    async fn checked_cold_a_key_nothing_retires_is_kept_proving_only_its_own_record() {
        let (lookup, _, proofs) = lookup_counting(repo_holding(&fifty_keys())).await;
        let store = MemoryStore::holding(11, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        replace_retired_device_key(true, Some(store.as_ref()), &lookup, "did:plc:tester").await;
        assert!(store.saves.lock().is_empty());
        assert_eq!(
            count(&proofs),
            1,
            "no retirement names the key; its own record carries its expiry"
        );
        assert_eq!(
            lookup
                .proven_device_records("did:plc:tester")
                .await
                .unwrap()
                .len(),
            50,
            "the check kept no partial listing"
        );
    }

    #[tokio::test]
    async fn checked_cold_a_key_another_live_key_retired_is_replaced_proving_only_what_decides_it()
    {
        let mut repo = repo_holding(&fifty_keys());
        repo.add(
            crate::identity_records::DEVICE_KEY_TYPE,
            &retirement_by(107, 11, &retired()),
        );
        let (lookup, _, proofs) = lookup_counting(repo).await;
        let store = MemoryStore::holding(11, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        replace_retired_device_key(true, Some(store.as_ref()), &lookup, "did:plc:tester").await;
        assert_eq!(store.saves.lock().len(), 1, "the retired key is replaced");
        assert_eq!(
            count(&proofs),
            3,
            "the retirement, the key's record and the signer's record"
        );
        assert_eq!(
            lookup
                .proven_device_records("did:plc:tester")
                .await
                .unwrap()
                .len(),
            51
        );
    }

    #[tokio::test]
    async fn checked_cold_a_retirement_whose_proof_fails_keeps_the_key() {
        let mut repo = repo_holding(&fifty_keys());
        repo.add_forged(
            crate::identity_records::DEVICE_KEY_TYPE,
            &retirement_by(103, 11, &retired()),
            &record_for(11),
        );
        let (lookup, _, proofs) = lookup_counting(repo).await;
        let store = MemoryStore::holding(11, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        replace_retired_device_key(true, Some(store.as_ref()), &lookup, "did:plc:tester").await;
        assert!(store.saves.lock().is_empty());
        assert_eq!(count(&proofs), 3);
    }

    #[tokio::test]
    async fn checked_cold_a_retirement_signed_by_a_key_already_retired_keeps_the_key_as_the_full_fold_does()
     {
        let signer_gone = retirement_by(111, 111, &hours_ago(46));
        let late = retirement_by(111, 11, &retired());
        let mut all = fifty_keys();
        all.extend([signer_gone.clone(), late.clone()]);
        let kid = crate::sigtag::derive_kid(
            &ed25519_dalek::SigningKey::from_bytes(&[11; 32]).verifying_key(),
        );
        let full = crate::identity_records::device_key_history("did:plc:tester", &all);
        let key = full.iter().find(|k| k.kid == kid).unwrap();
        // Only its expiry, which is still ahead.
        assert_eq!(key.retired_at, Some(key.expires_at));

        let (lookup, _, proofs) = lookup_counting(repo_holding(&all)).await;
        let store = MemoryStore::holding(11, Some("at://did:plc:tester/at.freeq.deviceKey/3k"));
        replace_retired_device_key(true, Some(store.as_ref()), &lookup, "did:plc:tester").await;
        assert!(store.saves.lock().is_empty());
        assert_eq!(count(&proofs), 4);
    }

    #[tokio::test]
    async fn without_a_new_sign_in_a_retired_key_is_kept() {
        assert!(!ConnectConfig::default().fresh_sign_in);
        let (lookup, hits) =
            lookup_listing(repo_holding(&[record_for(11), retirement_of(11)])).await;
        let store = MemoryStore::holding(11, Some("at://did:plc:tester/at.freeq.deviceKey/3old"));
        replace_retired_device_key(false, Some(store.as_ref()), &lookup, "did:plc:tester").await;
        assert!(store.saves.lock().is_empty());
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn without_a_store_a_session_key_is_minted_and_nothing_is_published() {
        let enrollment = StubEnrollment::answering(EnrollOutcome::NeedsSignIn);
        let first = connect_once(config_with(None, Some(enrollment.clone()))).await;
        let second = connect_once(config_with(None, Some(enrollment.clone()))).await;
        assert_ne!(first.msgsig(), second.msgsig());
        assert!(enrollment.calls.lock().is_empty());
        assert_eq!(first.unpublished_events(), 0);
    }
}

#[cfg(test)]
mod verdict_tests {
    use super::*;
    use crate::verdict::{KeyLayer, Verdict, VerdictState};
    use axum::extract::Path;
    use axum::http::StatusCode;
    use axum::routing::get;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const OWN_NICK: &str = "me";
    const OWN_DID: &str = "did:plc:me";
    /// The stub server's name: the host the tests connect to, as a server
    /// is named for the host it is reached at.
    const SERVER_DID: &str = "did:web:127.0.0.1";

    fn spec(name: &str) -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../spec")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn b64(key: &[u8; 32]) -> String {
        URL_SAFE_NO_PAD.encode(key)
    }

    fn raw_key(b64url: &str) -> [u8; 32] {
        URL_SAFE_NO_PAD.decode(b64url).unwrap().try_into().unwrap()
    }

    fn public(seed: u8) -> [u8; 32] {
        *ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .as_bytes()
    }

    // ── the origin server ────────────────────────────────────────────────

    /// Signers' keys by (DID, kid), each with an optional removal date.
    type HeldKeys = HashMap<(String, String), ([u8; 32], Option<i64>)>;

    /// What the stub origin server holds: signers' keys by (DID, kid), with
    /// an optional removal date, and its own key set.
    #[derive(Default)]
    struct Origin {
        keys: parking_lot::Mutex<HeldKeys>,
        server_keys: Vec<[u8; 32]>,
        /// When the server's own keys were removed, if they were.
        server_removed_at: Option<i64>,
        /// The name the server claims, when not its own host's (SERVER_DID).
        claims: Option<&'static str>,
        /// Keys the server rotated to after the test began, listed after
        /// `server_keys`.
        rotated_keys: parking_lot::Mutex<Vec<[u8; 32]>>,
        /// Answer the server's key set with this status instead, while set.
        set_status: parking_lot::Mutex<Option<u16>>,
        /// Held back this long before the server's key set is answered.
        set_delay_ms: u64,
        /// Held back this long before a signer's key is answered.
        delay_ms: u64,
        set_reads: AtomicUsize,
        /// Requests for one signer's key.
        key_reads: AtomicUsize,
        /// The DID each of those requests named, in order.
        keys_asked: parking_lot::Mutex<Vec<String>>,
        /// Requests to any path the origin does not serve, the batch key
        /// route among them.
        other_reads: Arc<AtomicUsize>,
        /// Each task's history, by task id, as `/api/v1/actions/{id}` answers.
        actions: parking_lot::Mutex<HashMap<String, Value>>,
        /// The bearer the task history asks for; any request passes without.
        bearer: Option<&'static str>,
        /// Answer the task history with this status instead, while set.
        action_status: parking_lot::Mutex<Option<u16>>,
        /// Held back this long before a task's history is answered.
        action_delay_ms: u64,
        action_reads: AtomicUsize,
        /// The accounts whose records the server's record cache serves, as
        /// the PDS holds them: the listing route and each record's proof.
        /// Any other account's routes are not served.
        repos: parking_lot::Mutex<HashMap<String, SharedRepo>>,
        /// Requests to the listing route.
        record_reads: AtomicUsize,
    }

    type SharedRepo = Arc<parking_lot::Mutex<crate::test_support::StubRepo>>;

    impl Origin {
        /// How many requests for one of `did`'s keys came.
        fn asked_for(&self, did: &str) -> usize {
            self.keys_asked.lock().iter().filter(|d| *d == did).count()
        }

        fn hold(&self, did: &str, key: [u8; 32], removed_at: Option<i64>) {
            let kid = crate::sigtag::derive_kid_bytes(&key);
            self.keys
                .lock()
                .insert((did.to_string(), kid), (key, removed_at));
        }
    }

    async fn serve(router: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        base
    }

    async fn serve_origin(origin: Arc<Origin>) -> String {
        use axum::response::IntoResponse;
        let other = origin.other_reads.clone();
        let (o1, o2, o3, o4) = (
            origin.clone(),
            origin.clone(),
            origin.clone(),
            origin.clone(),
        );
        let (o5, o6) = (origin.clone(), origin);
        let router = axum::Router::new()
            .route(
                "/api/v1/records/{did}/{collection}",
                get(move |Path((did, collection)): Path<(String, String)>| {
                    let o = o5.clone();
                    async move {
                        let Some(repo) = o.repos.lock().get(&did).cloned() else {
                            o.other_reads.fetch_add(1, Ordering::SeqCst);
                            return StatusCode::NOT_FOUND.into_response();
                        };
                        o.record_reads.fetch_add(1, Ordering::SeqCst);
                        let query = HashMap::from([
                            ("repo".to_string(), did.clone()),
                            ("collection".to_string(), collection.clone()),
                        ]);
                        let listed = repo
                            .lock()
                            .respond("/xrpc/com.atproto.repo.listRecords", &query)
                            .and_then(|(_, _, body)| serde_json::from_slice::<Value>(&body).ok())
                            .unwrap_or_default();
                        axum::Json(json!({
                            "did": did,
                            "collection": collection,
                            "fetched_at": chrono::Utc::now().timestamp(),
                            "stale": false,
                            "records": listed["records"],
                        }))
                        .into_response()
                    }
                }),
            )
            .route(
                "/api/v1/records/{did}/{collection}/{rkey}/proof",
                get(
                    move |Path((did, collection, rkey)): Path<(String, String, String)>| {
                        let o = o6.clone();
                        async move {
                            let Some(repo) = o.repos.lock().get(&did).cloned() else {
                                o.other_reads.fetch_add(1, Ordering::SeqCst);
                                return StatusCode::NOT_FOUND.into_response();
                            };
                            let query = HashMap::from([
                                ("did".to_string(), did),
                                ("collection".to_string(), collection),
                                ("rkey".to_string(), rkey),
                            ]);
                            let answer = repo
                                .lock()
                                .respond("/xrpc/com.atproto.sync.getRecord", &query);
                            match answer {
                                Some((200, _, car)) => {
                                    ([("content-type", "application/vnd.ipld.car")], car)
                                        .into_response()
                                }
                                _ => StatusCode::NOT_FOUND.into_response(),
                            }
                        }
                    },
                ),
            )
            .route(
                "/api/v1/actions/{id}",
                get(
                    move |Path(id): Path<String>, headers: axum::http::HeaderMap| {
                        let o = o4.clone();
                        async move {
                            o.action_reads.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(std::time::Duration::from_millis(o.action_delay_ms))
                                .await;
                            if let Some(status) = *o.action_status.lock() {
                                return Err(StatusCode::from_u16(status).unwrap());
                            }
                            if let Some(bearer) = o.bearer {
                                let sent = headers
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .and_then(|v| v.strip_prefix("Bearer "));
                                if sent != Some(bearer) {
                                    return Err(StatusCode::FORBIDDEN);
                                }
                            }
                            let held = o.actions.lock().get(&id).cloned();
                            held.map(axum::Json).ok_or(StatusCode::NOT_FOUND)
                        }
                    },
                ),
            )
            .route(
                "/api/v1/signing-key",
                get(move || {
                    let o = o1.clone();
                    async move {
                        axum::Json(json!({
                            "did": o.claims.unwrap_or(SERVER_DID),
                            "public_key": o.server_keys.first().map(b64),
                        }))
                    }
                }),
            )
            .route(
                "/api/v1/signing-keys/{did}",
                get(move |Path(did): Path<String>| {
                    let o = o2.clone();
                    async move {
                        use axum::response::IntoResponse;
                        o.set_reads.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(std::time::Duration::from_millis(o.set_delay_ms)).await;
                        if let Some(status) = *o.set_status.lock() {
                            return StatusCode::from_u16(status).unwrap().into_response();
                        }
                        if did != o.claims.unwrap_or(SERVER_DID) {
                            return axum::Json(json!({ "did": did, "keys": [] })).into_response();
                        }
                        let rotated = o.rotated_keys.lock().clone();
                        let keys: Vec<Value> = o
                            .server_keys
                            .iter()
                            .chain(rotated.iter())
                            .map(|k| {
                                json!({
                                    "kid": crate::sigtag::derive_kid_bytes(k),
                                    "public_key": b64(k),
                                    "removed_at": o.server_removed_at,
                                })
                            })
                            .collect();
                        axum::Json(json!({ "did": did, "keys": keys })).into_response()
                    }
                }),
            )
            .route(
                "/api/v1/signing-keys/{did}/{kid}",
                get(move |Path((did, kid)): Path<(String, String)>| {
                    let o = o3.clone();
                    async move {
                        o.key_reads.fetch_add(1, Ordering::SeqCst);
                        o.keys_asked.lock().push(did.clone());
                        if o.delay_ms > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(o.delay_ms)).await;
                        }
                        let held = o.keys.lock().get(&(did.clone(), kid.clone())).copied();
                        let (key, removed_at) = held.ok_or(StatusCode::NOT_FOUND)?;
                        Ok::<_, StatusCode>(axum::Json(json!({
                            "did": did,
                            "kid": kid,
                            "public_key": b64(&key),
                            "registered_at": 1_700_000_000,
                            "removed_at": removed_at,
                        })))
                    }
                }),
            )
            .fallback(move || {
                other.fetch_add(1, Ordering::SeqCst);
                async { StatusCode::NOT_FOUND }
            });
        serve(router).await
    }

    fn key_lookup(
        origin: &str,
        documents: Vec<crate::did::DidDocument>,
    ) -> Arc<crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>> {
        let resolver = crate::did::DidResolver::static_map(
            documents.into_iter().map(|d| (d.id.clone(), d)).collect(),
        );
        let reader = crate::identity_records::RecordReader::new(
            resolver,
            freeq_oauth::SharedClient(reqwest::Client::new()),
        );
        Arc::new(crate::key_lookup::KeyLookup::new(
            reader,
            Some(origin.to_string()),
            std::time::Duration::from_secs(3600),
        ))
    }

    // ── a session ────────────────────────────────────────────────────────

    struct Session {
        server: TcpStream,
        events: mpsc::Receiver<Event>,
        _handle: ClientHandle,
    }

    /// What a delivered line said about its signature, and what it came to.
    struct Seen {
        delivered: Option<Verdict>,
        settled: Option<Verdict>,
        /// The Act event's verdict, when the line was one.
        act: Option<Option<Verdict>>,
        msgid: Option<String>,
    }

    impl Session {
        async fn open(
            lookup: Option<Arc<crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>>>,
            own_did: &str,
        ) -> Session {
            Self::open_welcomed(lookup, own_did, "127.0.0.1").await
        }

        /// A session welcomed (001) under `welcome`.
        async fn open_welcomed(
            lookup: Option<Arc<crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>>>,
            own_did: &str,
            welcome: &str,
        ) -> Session {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            let config = ConnectConfig {
                nick: OWN_NICK.to_string(),
                key_lookup: lookup,
                ..Default::default()
            };
            let (handle, events) =
                connect_with_stream(EstablishedConnection::Plain(client), config, None);
            let mut session = Session {
                server,
                events,
                _handle: handle,
            };
            for line in [
                ":srv CAP * LS :sasl message-tags".to_string(),
                ":srv CAP * ACK :sasl message-tags".to_string(),
                format!(":srv 900 {OWN_NICK} :You are now logged in as {own_did}"),
                format!(":srv 903 {OWN_NICK} :SASL authentication successful"),
                // The name the connected server signs under.
                format!(":{welcome} 001 {OWN_NICK} :Welcome"),
            ] {
                session.send(&line).await;
            }
            session
                .wait(|e| matches!(e, Event::Registered { .. }))
                .await;
            session
        }

        async fn send(&mut self, line: &str) {
            self.server
                .write_all(format!("{}\r\n", line.trim_end()).as_bytes())
                .await
                .unwrap();
            // Keep the client's writes drained.
            let mut sink = [0u8; 4096];
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(5),
                self.server.read(&mut sink),
            )
            .await;
        }

        async fn wait(&mut self, want: impl Fn(&Event) -> bool) -> Event {
            self.wait_within(5, want).await
        }

        async fn wait_within(&mut self, secs: u64, want: impl Fn(&Event) -> bool) -> Event {
            tokio::time::timeout(std::time::Duration::from_secs(secs), async {
                loop {
                    let event = self.events.recv().await.expect("the session ended");
                    if want(&event) {
                        return event;
                    }
                }
            })
            .await
            .expect("no such event in time")
        }

        /// The next message or TAGMSG delivered, and the verdict it settles
        /// on: its own, or the `Event::Verdict` that follows a pending one.
        async fn next_line(&mut self) -> Seen {
            let mut act = None;
            let (delivered, msgid) = loop {
                match self
                    .wait(|e| {
                        matches!(
                            e,
                            Event::Message { .. } | Event::TagMsg { .. } | Event::Act { .. }
                        )
                    })
                    .await
                {
                    Event::Act { verdict, .. } => act = Some(verdict),
                    Event::Message { verdict, tags, .. } | Event::TagMsg { verdict, tags, .. } => {
                        let id = tags
                            .get(crate::chatsig::EVENT_ID_TAG)
                            .or_else(|| tags.get("msgid"))
                            .cloned();
                        break (verdict, id);
                    }
                    _ => unreachable!(),
                }
            };
            // A ruling's Act goes up after its TAGMSG, and before the
            // verdict that follows a pending one.
            let settled = match &delivered {
                Some(v) if v.state == VerdictState::Pending => loop {
                    match self
                        .wait(|e| matches!(e, Event::Verdict { .. } | Event::Act { .. }))
                        .await
                    {
                        Event::Verdict { verdict, .. } => break Some(verdict),
                        Event::Act { verdict, .. } => act = Some(verdict),
                        _ => unreachable!(),
                    }
                },
                other => other.clone(),
            };
            Seen {
                delivered,
                settled,
                act,
                msgid,
            }
        }

        /// The verdict the next message is delivered with.
        async fn next_delivered(&mut self) -> Option<Verdict> {
            match self.wait(|e| matches!(e, Event::Message { .. })).await {
                Event::Message { verdict, .. } => verdict,
                _ => unreachable!(),
            }
        }

        /// The next `Event::Verdict`, waited for up to `secs`.
        async fn next_verdict_within(&mut self, secs: u64) -> Verdict {
            match self
                .wait_within(secs, |e| matches!(e, Event::Verdict { .. }))
                .await
            {
                Event::Verdict { verdict, .. } => verdict,
                _ => unreachable!(),
            }
        }
    }

    // ── wire lines ───────────────────────────────────────────────────────

    fn line(
        tags: HashMap<String, String>,
        command: &str,
        target: &str,
        body: Option<&str>,
    ) -> String {
        let mut params = vec![target];
        params.extend(body);
        let mut msg = crate::irc::Message::with_tags(tags, command, params);
        msg.prefix = Some("sender!u@h".to_string());
        msg.to_string()
    }

    /// The wire a chat vector's `input` describes: one line, or a
    /// `draft/multiline` batch for a body with newlines. Returns the lines
    /// and the DID this session must hold for a DM venue to rebuild.
    fn chat_wire(input: &Value, sig_tag: &str) -> (Vec<String>, String) {
        let s = |k: &str| input.get(k).and_then(|v| v.as_str());
        let from = s("from").unwrap();
        let msgid = s("msgid").unwrap();
        let target = s("target").unwrap();
        let (wire_target, own) = match target.strip_prefix("dm:") {
            Some(pair) => {
                let other = pair.split(',').find(|d| *d != from).unwrap();
                (OWN_NICK.to_string(), other.to_string())
            }
            None => (
                s("rawTarget").unwrap_or(target).to_string(),
                OWN_DID.to_string(),
            ),
        };
        let mut tags: HashMap<String, String> = HashMap::from([
            ("account".to_string(), from.to_string()),
            ("msgid".to_string(), msgid.to_string()),
            (crate::chatsig::EVENT_ID_TAG.to_string(), msgid.to_string()),
            (crate::sigtag::SIG_TAG.to_string(), sig_tag.to_string()),
        ]);
        let mut put = |k: &str, v: Option<&str>| {
            if let Some(v) = v {
                tags.insert(k.to_string(), v.to_string());
            }
        };
        match s("kind").unwrap() {
            "message" => {
                put("+reply", s("reply"));
                put("+draft/edit", s("edit"));
                for (k, v) in input
                    .get("tags")
                    .and_then(|t| t.as_object())
                    .into_iter()
                    .flatten()
                {
                    put(k, v.as_str());
                }
            }
            "delete" => put("+draft/delete", s("subject")),
            "react" => {
                put("+react", s("emoji"));
                put("+reply", s("subject"));
            }
            "unreact" => {
                put("+freeq.at/unreact", s("emoji"));
                put("+reply", s("subject"));
            }
            "coordination" => {
                put("+freeq.at/event", s("eventType"));
                put("+freeq.at/payload", s("payload"));
                put("+freeq.at/ref", s("ref"));
                put("+freeq.at/evidence-type", s("evidence"));
            }
            other => panic!("no wire for {other}"),
        }
        let lines = match s("bodyText") {
            Some(body) if body.contains('\n') => {
                let mut out = vec![
                    line(
                        tags,
                        "BATCH",
                        "+b1",
                        Some(&format!("draft/multiline {wire_target}")),
                    )
                    .replace(":draft/multiline", "draft/multiline"),
                ];
                for chunk in body.split('\n') {
                    out.push(line(
                        HashMap::from([("batch".to_string(), "b1".to_string())]),
                        "PRIVMSG",
                        &wire_target,
                        Some(chunk),
                    ));
                }
                out.push(":sender!u@h BATCH -b1".to_string());
                out
            }
            Some(body) => vec![line(tags, "PRIVMSG", &wire_target, Some(body))],
            None => vec![line(tags, "TAGMSG", &wire_target, None)],
        };
        (lines, own)
    }

    /// The canonical a chat input rebuilds to, taken the way the receive
    /// path takes it.
    fn rebuilt(input: &Value, sig_tag: &str) -> String {
        let (lines, own) = chat_wire(input, sig_tag);
        let first = crate::irc::Message::parse(&lines[0]).unwrap();
        let body = input.get("bodyText").and_then(|v| v.as_str());
        let target = if body.is_some_and(|b| b.contains('\n')) {
            first.params[2].clone()
        } else {
            first.params[0].clone()
        };
        let look = crate::verdict::first_look(&crate::verdict::Line {
            tags: &first.tags,
            target: &target,
            body: if first.command == "TAGMSG" {
                None
            } else {
                body
            },
            own_did: Some(&own),
            target_did: None,
        });
        match look {
            crate::verdict::FirstLook::Check(signed) => match signed.doc {
                crate::verdict::SignedDoc::Chat(canonical) => canonical,
                other => panic!("not a chat document: {other:?}"),
            },
            other => panic!("nothing to check: {other:?}"),
        }
    }

    /// The wire an act vector describes, with its own id and signature.
    fn act_wire(tags: &Value, target: &str, id: &str, sig_tag: &str) -> (String, String) {
        let mut wire: HashMap<String, String> = tags
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        wire.insert(crate::sigtag::SIG_TAG.to_string(), sig_tag.to_string());
        wire.insert(crate::chatsig::EVENT_ID_TAG.to_string(), id.to_string());
        let from = wire.get("+freeq.at/from").cloned().unwrap_or_default();
        let (wire_target, own) = match target.strip_prefix("dm:") {
            Some(pair) => {
                let other = pair.split(',').find(|d| *d != from).unwrap();
                (OWN_NICK.to_string(), other.to_string())
            }
            None => (target.to_string(), OWN_DID.to_string()),
        };
        (line(wire, "TAGMSG", &wire_target, None), own)
    }

    /// Send `lines` on a fresh session holding `own`, against an origin that
    /// holds `keys`, and say what the line came to.
    async fn through_the_receive_path(
        lines: &[String],
        own: &str,
        keys: &[(&str, [u8; 32])],
    ) -> Seen {
        let origin = Origin::default();
        for (did, key) in keys {
            origin.hold(did, *key, None);
        }
        let base = serve_origin(Arc::new(origin)).await;
        let mut session = Session::open(Some(key_lookup(&base, vec![])), own).await;
        for l in lines {
            session.send(l).await;
        }
        session.next_line().await
    }

    fn state_named(name: &str) -> VerdictState {
        VerdictState::ALL
            .into_iter()
            .find(|s| s.name() == name)
            .unwrap()
    }

    // ── the vectors ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn every_chat_vector_reaches_device() {
        let spec = spec("chat-signing-vectors.json");
        for vector in spec["vectors"].as_array().unwrap() {
            let name = vector["name"].as_str().unwrap();
            let input = &vector["input"];
            let sig = vector["sigTag"].as_str().unwrap();
            assert_eq!(
                rebuilt(input, sig),
                vector["canonical"].as_str().unwrap(),
                "{name}: the receive path rebuilds the vector's canonical"
            );
            let (lines, own) = chat_wire(input, sig);
            let from = input["from"].as_str().unwrap();
            let key = raw_key(vector["publicKey"].as_str().unwrap());
            let seen = through_the_receive_path(&lines, &own, &[(from, key)]).await;
            assert_eq!(
                seen.settled,
                Some(Verdict {
                    state: VerdictState::Device,
                    layer: Some(KeyLayer::Vouched),
                    kid: Some(vector["kid"].as_str().unwrap().to_string()),
                    key_source: Some(crate::key_lookup::KeySource::OriginServer),
                }),
                "{name}"
            );
        }
    }

    /// The values behind the negatives whose tampered field is hashed in the
    /// canonical (`freeq-sdk/src/chatsig.rs`, where the negatives are built).
    const ALTERED_BODY: &str = "ship it tomorrow";
    const ALTERED_PAYLOAD: &str = "%7B%22summary%22%3A%22not%20done%22%7D";

    /// A chat negative as a wire input: the named vector's input with the
    /// tampered canonical's changed fields applied.
    fn tampered_input(base: &Value, name: &str, tampered: &Value) -> Value {
        let mut input = base.clone();
        let set = |input: &mut Value, k: &str, v: Option<&Value>| match v {
            Some(v) => input[k] = v.clone(),
            None => {
                input.as_object_mut().unwrap().remove(k);
            }
        };
        match name {
            "altered-body" => input["bodyText"] = json!(ALTERED_BODY),
            "altered-coordination-payload" => input["payload"] = json!(ALTERED_PAYLOAD),
            _ => {}
        }
        for field in ["edit", "subject", "emoji", "evidence", "ref"] {
            set(&mut input, field, tampered.get(field));
        }
        if let Some(target) = tampered.get("target") {
            input["target"] = target.clone();
            input.as_object_mut().unwrap().remove("rawTarget");
        }
        match tampered.get("kind").and_then(|k| k.as_str()) {
            Some("coordination") | None => {}
            Some(kind) => input["kind"] = json!(kind),
        }
        if let Some(coord) = tampered.get("coord").and_then(|c| c.as_object()) {
            let mut tags = serde_json::Map::new();
            for (k, v) in coord {
                tags.insert(format!("+freeq.at/{k}"), v.clone());
            }
            input["tags"] = Value::Object(tags);
        }
        input
    }

    #[tokio::test]
    async fn every_chat_negative_reaches_its_verdict() {
        let spec = spec("chat-signing-vectors.json");
        let vectors = spec["vectors"].as_array().unwrap();
        for negative in spec["negatives"].as_array().unwrap() {
            let name = negative["name"].as_str().unwrap();
            let base = vectors
                .iter()
                .find(|v| v["name"] == negative["vector"])
                .unwrap();
            let (input, sig) = match negative.get("tamperedCanonical") {
                Some(tampered) => {
                    let tampered_doc: Value =
                        serde_json::from_str(tampered.as_str().unwrap()).unwrap();
                    let input = tampered_input(&base["input"], name, &tampered_doc);
                    let sig = base["sigTag"].as_str().unwrap();
                    assert_eq!(
                        rebuilt(&input, sig),
                        tampered.as_str().unwrap(),
                        "{name}: the wire rebuilds to the tampered document"
                    );
                    (input, sig)
                }
                None => (base["input"].clone(), negative["sigTag"].as_str().unwrap()),
            };
            let (lines, own) = chat_wire(&input, sig);
            let from = input["from"].as_str().unwrap();
            let key = raw_key(base["publicKey"].as_str().unwrap());
            let seen = through_the_receive_path(&lines, &own, &[(from, key)]).await;
            assert_eq!(
                seen.settled.map(|v| v.state),
                Some(state_named(negative["expected"].as_str().unwrap())),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn every_act_vector_reaches_device() {
        let spec = spec("act-signing-vectors.json");
        for vector in spec["vectors"].as_array().unwrap() {
            let name = vector["name"].as_str().unwrap();
            let (wire, own) = act_wire(
                &vector["tags"],
                vector["target"].as_str().unwrap(),
                vector["id"].as_str().unwrap(),
                vector["sigTag"].as_str().unwrap(),
            );
            let from = vector["tags"]["+freeq.at/from"].as_str().unwrap();
            let key = raw_key(vector["publicKey"].as_str().unwrap());
            let seen = through_the_receive_path(&[wire], &own, &[(from, key)]).await;
            let expected = Verdict {
                state: VerdictState::Device,
                layer: Some(KeyLayer::Vouched),
                kid: Some(vector["kid"].as_str().unwrap().to_string()),
                key_source: Some(crate::key_lookup::KeySource::OriginServer),
            };
            assert_eq!(seen.settled, Some(expected.clone()), "{name}");
            let verb = vector["tags"]["+freeq.at/act-verb"].as_str().unwrap();
            match crate::act_transitions::is_ruling(verb) {
                // No opener seen and none to read: its referee cannot be
                // known, so it is hidden; its TAGMSG still settles.
                true => assert_eq!(
                    seen.act, None,
                    "{name}: a ruling whose referee cannot be known never goes up"
                ),
                false => assert_eq!(
                    seen.act.flatten().map(|v| v.state),
                    seen.delivered.map(|v| v.state),
                    "{name}: the act event and its TAGMSG carry one verdict"
                ),
            }
        }
    }

    #[tokio::test]
    async fn every_act_negative_reaches_its_verdict() {
        let spec = spec("act-signing-vectors.json");
        let vectors = spec["vectors"].as_array().unwrap();
        for negative in spec["negatives"].as_array().unwrap() {
            let name = negative["name"].as_str().unwrap();
            let base = vectors
                .iter()
                .find(|v| v["name"] == negative["vector"])
                .unwrap();
            let mut tags = base["tags"].clone();
            if let Some(swapped) = negative.get("swappedTag") {
                tags[swapped["name"].as_str().unwrap()] = swapped["value"].clone();
            }
            if let Some(stripped) = negative.get("strippedTag").and_then(|t| t.as_str()) {
                tags.as_object_mut().unwrap().remove(stripped);
            }
            let mut sig = base["sigTag"].as_str().unwrap().to_string();
            if let Some(alg) = negative.get("sigAlgorithm").and_then(|a| a.as_str()) {
                sig = format!("{alg}:{}", sig.split_once(':').unwrap().1);
            }
            let (wire, own) = act_wire(
                &tags,
                negative["target"].as_str().unwrap(),
                negative["id"].as_str().unwrap(),
                &sig,
            );
            let from = base["tags"]["+freeq.at/from"].as_str().unwrap();
            let key = raw_key(base["publicKey"].as_str().unwrap());
            let seen = through_the_receive_path(&[wire], &own, &[(from, key)]).await;
            assert_eq!(
                seen.settled.map(|v| v.state),
                Some(state_named(negative["expected"].as_str().unwrap())),
                "{name}"
            );
        }
    }

    // ── the other states ─────────────────────────────────────────────────

    const SIGNER: &str = "did:plc:signer";

    /// A channel message signed by `seed`, with a fresh ULID msgid.
    fn signed_message(seed: u8, body: &str) -> (String, String) {
        let msgid = crate::chatsig::new_event_id();
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let sig = crate::chatsig::ChatDoc::message(SIGNER, &msgid, "#room", body).sign(&key);
        let tags = HashMap::from([
            ("account".to_string(), SIGNER.to_string()),
            ("msgid".to_string(), msgid.clone()),
            (crate::sigtag::SIG_TAG.to_string(), sig),
        ]);
        (line(tags, "PRIVMSG", "#room", Some(body)), msgid)
    }

    #[tokio::test]
    async fn a_key_no_source_holds_is_unverifiable() {
        let (wire, _) = signed_message(21, "hello");
        let seen = through_the_receive_path(&[wire], OWN_DID, &[]).await;
        assert_eq!(seen.delivered.map(|v| v.state), Some(VerdictState::Pending));
        assert_eq!(
            seen.settled.map(|v| v.state),
            Some(VerdictState::Unverifiable)
        );
    }

    #[tokio::test]
    async fn a_line_is_delivered_pending_and_its_verdict_follows() {
        let origin = Origin {
            delay_ms: 300,
            ..Default::default()
        };
        origin.hold(SIGNER, public(22), None);
        let base = serve_origin(Arc::new(origin)).await;
        let mut session = Session::open(Some(key_lookup(&base, vec![])), OWN_DID).await;
        let (wire, msgid) = signed_message(22, "hello there");
        session.send(&wire).await;
        let delivered = session.wait(|e| matches!(e, Event::Message { .. })).await;
        let Event::Message { verdict, text, .. } = delivered else {
            unreachable!()
        };
        assert_eq!(text, "hello there", "the line is not held for its check");
        assert_eq!(verdict.map(|v| v.state), Some(VerdictState::Pending));
        let Event::Verdict {
            msgid: late,
            verdict,
        } = session.wait(|e| matches!(e, Event::Verdict { .. })).await
        else {
            unreachable!()
        };
        assert_eq!(late, msgid);
        assert_eq!(verdict.state, VerdictState::Device);
    }

    #[tokio::test]
    async fn a_kid_in_the_servers_set_is_the_servers() {
        let origin = Origin {
            server_keys: vec![public(23)],
            ..Default::default()
        };
        let base = serve_origin(Arc::new(origin)).await;
        let mut session = Session::open(Some(key_lookup(&base, vec![])), OWN_DID).await;

        let (first, _) = signed_message(23, "on your behalf");
        session.send(&first).await;
        let seen = session.next_line().await;
        assert_eq!(seen.delivered.map(|v| v.state), Some(VerdictState::Pending));
        assert_eq!(seen.settled.map(|v| v.state), Some(VerdictState::Server));

        // Once the set is known, the next one is decided as it is delivered.
        let (second, _) = signed_message(23, "again");
        session.send(&second).await;
        let seen = session.next_line().await;
        assert_eq!(seen.delivered.map(|v| v.state), Some(VerdictState::Server));
    }

    #[tokio::test]
    async fn an_unfamiliar_kid_reads_the_servers_set_once_more() {
        let origin = Arc::new(Origin::default());
        let base = serve_origin(origin.clone()).await;
        let mut session = Session::open(Some(key_lookup(&base, vec![])), OWN_DID).await;
        for body in ["one", "two"] {
            let (wire, _) = signed_message(24, body);
            session.send(&wire).await;
            let seen = session.next_line().await;
            assert_eq!(
                seen.settled.map(|v| v.state),
                Some(VerdictState::Unverifiable)
            );
        }
        assert_eq!(
            origin.set_reads.load(Ordering::SeqCst),
            2,
            "the first read, and one more for the unfamiliar kid"
        );
    }

    #[tokio::test]
    async fn a_line_with_no_signature_is_unsigned() {
        let seen = through_the_receive_path(
            &[":sender!u@h PRIVMSG #room :plain".to_string()],
            OWN_DID,
            &[],
        )
        .await;
        assert_eq!(
            seen.delivered.map(|v| v.state),
            Some(VerdictState::Unsigned)
        );
    }

    #[tokio::test]
    async fn a_key_the_origin_removed_before_the_message_is_retired() {
        let origin = Origin::default();
        origin.hold(SIGNER, public(25), Some(1_700_000_000));
        let base = serve_origin(Arc::new(origin)).await;
        let mut session = Session::open(Some(key_lookup(&base, vec![])), OWN_DID).await;
        let (wire, _) = signed_message(25, "too late");
        session.send(&wire).await;
        let seen = session.next_line().await;
        assert_eq!(seen.settled.map(|v| v.state), Some(VerdictState::Retired));
    }

    /// A PDS for SIGNER listing `records` with repository proofs, and SIGNER's
    /// DID document naming the key that signs them.
    async fn signer_pds(records: &[Value]) -> crate::did::DidDocument {
        signer_repo(records).await.0
    }

    /// [`signer_pds`], with its repository, to list more records in later,
    /// and a count of the listings it answered.
    async fn signer_repo(
        records: &[Value],
    ) -> (
        crate::did::DidDocument,
        Arc<parking_lot::Mutex<crate::test_support::StubRepo>>,
        Arc<AtomicUsize>,
    ) {
        use axum::response::IntoResponse;
        let mut repo = crate::test_support::StubRepo::new(SIGNER);
        for record in records {
            repo.add(crate::identity_records::DEVICE_KEY_TYPE, record);
        }
        let repo = Arc::new(parking_lot::Mutex::new(repo));
        let listings: Arc<AtomicUsize> = Default::default();
        let (answering, counting) = (repo.clone(), listings.clone());
        let base =
            serve(
                axum::Router::new().fallback(
                    move |uri: axum::http::Uri,
                          axum::extract::Query(q): axum::extract::Query<
                        HashMap<String, String>,
                    >| {
                        if uri.path() == "/xrpc/com.atproto.repo.listRecords" {
                            counting.fetch_add(1, Ordering::SeqCst);
                        }
                        let answer = answering.lock().respond(uri.path(), &q);
                        async move {
                            match answer {
                                Some((status, content_type, body)) => (
                                    StatusCode::from_u16(status).unwrap(),
                                    [("content-type", content_type)],
                                    body,
                                )
                                    .into_response(),
                                None => StatusCode::NOT_FOUND.into_response(),
                            }
                        }
                    },
                ),
            )
            .await;
        let document = repo.lock().document(&base);
        (document, repo, listings)
    }

    /// SIGNER's device key record for `seed`'s key, made a day ago.
    fn device_record(seed: u8) -> Value {
        serde_json::to_value(
            crate::identity_records::build_device_record(
                &crate::crypto::PrivateKey::ed25519_from_bytes(&[seed; 32]).unwrap(),
                SIGNER,
                &(chrono::Utc::now() - chrono::TimeDelta::days(1))
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                None,
            )
            .unwrap(),
        )
        .unwrap()
    }

    /// A chat line `signer` signed with `seed`'s key in #room.
    fn signed_message_as(seed: u8, signer: &str, body: &str) -> (String, String) {
        let msgid = crate::chatsig::new_event_id();
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let sig = crate::chatsig::ChatDoc::message(signer, &msgid, "#room", body).sign(&key);
        let tags = HashMap::from([
            ("account".to_string(), signer.to_string()),
            ("msgid".to_string(), msgid.clone()),
            (crate::sigtag::SIG_TAG.to_string(), sig),
        ]);
        (line(tags, "PRIVMSG", "#room", Some(body)), msgid)
    }

    /// The did:key DID of `seed`'s ed25519 key.
    fn did_key_of(seed: u8) -> String {
        let key = crate::crypto::PrivateKey::ed25519_from_bytes(&[seed; 32]).unwrap();
        format!("did:key:{}", key.public_key_multibase())
    }

    /// A lookup store holding `seed`'s key for `did` as the origin vouched
    /// for it.
    fn held_as_vouched(did: &str, seed: u8) -> Arc<crate::key_lookup::MemoryKeyLookupStore> {
        use crate::key_lookup::{CachedKey, FoundKeySnapshot, KeyLookupSnapshot, KeyLookupStore};
        let snapshot = KeyLookupSnapshot {
            version: crate::key_lookup::SNAPSHOT_VERSION,
            keys: vec![(
                (
                    did.to_string(),
                    crate::sigtag::derive_kid_bytes(&public(seed)),
                ),
                CachedKey {
                    other: Some(Some(FoundKeySnapshot {
                        public_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(public(seed)),
                        source: "OriginServer".to_string(),
                        retired_at: None,
                    })),
                    at: chrono::Utc::now().timestamp_millis(),
                },
            )],
            ..Default::default()
        };
        let store = Arc::new(crate::key_lookup::MemoryKeyLookupStore::default());
        store
            .save(&serde_json::to_string(&snapshot).unwrap())
            .unwrap();
        store
    }

    /// A did:key signer's key is read from its DID: no request, nothing
    /// kept, the full lock with its own sentence, even where the origin's
    /// answer for it is already held. A did:key signing with any other key
    /// is looked up as before.
    #[tokio::test]
    async fn a_did_key_signers_key_is_read_from_its_did() {
        use crate::key_lookup::KeySource;
        let bot = did_key_of(27);
        let (own, other) = (
            crate::sigtag::derive_kid_bytes(&public(27)),
            crate::sigtag::derive_kid_bytes(&public(28)),
        );
        let origin = Arc::new(Origin::default());
        origin.hold(&bot, public(27), None);
        origin.hold(&bot, public(28), None);
        let base = serve_origin(origin.clone()).await;
        // Held as the origin vouched for it, as an app that met the bot
        // before the lookup read a did:key from its DID holds it.
        let lookup = Arc::new(
            crate::key_lookup::KeyLookup::new(
                crate::identity_records::RecordReader::new(
                    crate::did::DidResolver::static_map(HashMap::new()),
                    freeq_oauth::SharedClient(reqwest::Client::new()),
                ),
                Some(base),
                std::time::Duration::from_secs(3600),
            )
            .with_store(held_as_vouched(&bot, 27)),
        );
        assert!(lookup.holds_origin_answer(&bot, &own).await);
        let reads = origin.key_reads.load(Ordering::SeqCst);
        let mut session = Session::open(Some(lookup.clone()), OWN_DID).await;
        let (wire, _) = signed_message_as(27, &bot, "from the bot");
        session.send(&wire).await;
        assert_eq!(
            session.next_line().await.settled,
            Some(Verdict {
                state: VerdictState::Device,
                layer: Some(KeyLayer::DidKey),
                kid: Some(own.clone()),
                key_source: Some(KeySource::DidKey),
            })
        );
        assert_eq!(
            origin.key_reads.load(Ordering::SeqCst),
            reads,
            "no key request"
        );
        assert!(
            lookup.holds_origin_answer(&bot, &own).await,
            "nothing kept for it"
        );
        assert_eq!(
            crate::verdict::sentence(VerdictState::Device, Some(KeyLayer::DidKey)),
            "Signed with the sender’s own key. The key is their identity."
        );
        let (wire, _) = signed_message_as(28, &bot, "with another key");
        session.send(&wire).await;
        assert_eq!(
            session.next_line().await.settled,
            Some(Verdict {
                state: VerdictState::Device,
                layer: Some(KeyLayer::Vouched),
                kid: Some(other),
                key_source: Some(KeySource::OriginServer),
            }),
            "not the DID's key: looked up as before"
        );
    }

    /// The signers of a history batch whose key is their did:key are not
    /// asked for in its prefetch.
    #[tokio::test]
    async fn a_history_batch_asks_no_key_for_a_did_key_signer() {
        let bot = did_key_of(27);
        let origin = Arc::new(Origin::default());
        let base = serve_origin(origin.clone()).await;
        let mut session = Session::open(Some(key_lookup(&base, vec![])), OWN_DID).await;
        session.send(":srv BATCH +h chathistory #room").await;
        let (wire, _) = signed_message_as(27, &bot, "in a replay");
        session.send(&format!("@batch=h;{}", &wire[1..])).await;
        session.send(":srv BATCH -h").await;
        assert_eq!(
            session.next_line().await.settled.map(|v| v.layer),
            Some(Some(KeyLayer::DidKey))
        );
        assert_eq!(origin.key_reads.load(Ordering::SeqCst), 0, "no key request");
        assert_eq!(
            origin.other_reads.load(Ordering::SeqCst),
            0,
            "no batch request"
        );
    }

    #[tokio::test]
    async fn a_key_in_the_signers_records_is_published() {
        let record = serde_json::to_value(
            crate::identity_records::build_device_record(
                &crate::crypto::PrivateKey::ed25519_from_bytes(&[26; 32]).unwrap(),
                SIGNER,
                &(chrono::Utc::now() - chrono::TimeDelta::days(1))
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        let origin = serve_origin(Arc::new(Origin::default())).await;
        let document = signer_pds(&[record]).await;
        let mut session = Session::open(Some(key_lookup(&origin, vec![document])), OWN_DID).await;
        let (wire, _) = signed_message(26, "from my own device");
        session.send(&wire).await;
        let seen = session.next_line().await;
        assert_eq!(
            seen.settled,
            Some(Verdict {
                state: VerdictState::Device,
                layer: Some(KeyLayer::Published),
                kid: Some(crate::sigtag::derive_kid_bytes(&public(26))),
                key_source: Some(crate::key_lookup::KeySource::IdentityRecord),
            })
        );
    }

    #[tokio::test]
    async fn a_key_the_signers_records_retire_is_retired_without_asking_the_origin() {
        let signer_key = crate::crypto::PrivateKey::ed25519_from_bytes(&[30; 32]).unwrap();
        let kid = crate::sigtag::derive_kid_bytes(&public(30));
        let records = vec![
            serde_json::to_value(
                crate::identity_records::build_device_record(
                    &signer_key,
                    SIGNER,
                    "2026-01-01T00:00:00Z",
                    None,
                )
                .unwrap(),
            )
            .unwrap(),
            serde_json::to_value(
                crate::identity_records::build_device_retirement(
                    &signer_key,
                    SIGNER,
                    &kid,
                    "2026-03-01T00:00:00Z",
                )
                .unwrap(),
            )
            .unwrap(),
        ];
        let document = signer_pds(&records).await;
        // The origin still serves the same key, with no removal date.
        let origin = Arc::new(Origin::default());
        origin.hold(SIGNER, public(30), None);
        let base = serve_origin(origin.clone()).await;
        let mut session = Session::open(Some(key_lookup(&base, vec![document])), OWN_DID).await;
        // Dated now, after the retirement.
        let (wire, _) = signed_message(30, "sent after I signed it out");
        session.send(&wire).await;
        let seen = session.next_line().await;
        assert_eq!(seen.settled.map(|v| v.state), Some(VerdictState::Retired));
        assert_eq!(origin.key_reads.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_device_verdict_makes_a_pairing_a_join_cannot_replace() {
        let origin = Origin::default();
        origin.hold(SIGNER, public(28), None);
        let base = serve_origin(Arc::new(origin)).await;
        let mut session = Session::open(Some(key_lookup(&base, vec![])), OWN_DID).await;
        let bound = |s: &Session| s._handle.did_maps.lock().nick_to_did.get("sender").cloned();

        let (wire, _) = signed_message(28, "it is me");
        session.send(&wire).await;
        let seen = session.next_line().await;
        assert_eq!(seen.settled.map(|v| v.state), Some(VerdictState::Device));
        session
            .send(":sender!u@h JOIN #room did:plc:impostor :someone")
            .await;
        session.wait(|e| matches!(e, Event::Joined { .. })).await;
        assert_eq!(bound(&session).as_deref(), Some(SIGNER));

        // Unsigned, the same line teaches a pairing a JOIN does replace.
        let mut plain = HashMap::from([("account".to_string(), SIGNER.to_string())]);
        plain.insert("msgid".to_string(), crate::chatsig::new_event_id());
        session
            .send(&line(plain, "PRIVMSG", "#room", Some("unsigned")).replace("sender!", "carol!"))
            .await;
        session.next_line().await;
        session
            .send(":carol!u@h JOIN #room did:plc:impostor :someone")
            .await;
        session.wait(|e| matches!(e, Event::Joined { .. })).await;
        let carol = session
            ._handle
            .did_maps
            .lock()
            .nick_to_did
            .get("carol")
            .cloned();
        assert_eq!(carol.as_deref(), Some("did:plc:impostor"));
    }

    #[tokio::test]
    async fn a_verified_multiline_message_makes_a_pairing_a_join_cannot_replace() {
        let origin = Origin::default();
        origin.hold(SIGNER, public(29), None);
        let base = serve_origin(Arc::new(origin)).await;
        let mut session = Session::open(Some(key_lookup(&base, vec![])), OWN_DID).await;

        let body = "first line\nsecond line";
        let msgid = crate::chatsig::new_event_id();
        let key = ed25519_dalek::SigningKey::from_bytes(&[29; 32]);
        let sig = crate::chatsig::ChatDoc::message(SIGNER, &msgid, "#room", body).sign(&key);
        let tags = HashMap::from([
            ("account".to_string(), SIGNER.to_string()),
            ("msgid".to_string(), msgid),
            (crate::sigtag::SIG_TAG.to_string(), sig),
        ]);
        session
            .send(
                &line(tags, "BATCH", "+b1", Some("draft/multiline #room"))
                    .replace(":draft/multiline", "draft/multiline"),
            )
            .await;
        for chunk in body.split('\n') {
            let batch = HashMap::from([("batch".to_string(), "b1".to_string())]);
            session
                .send(&line(batch, "PRIVMSG", "#room", Some(chunk)))
                .await;
        }
        session.send(":sender!u@h BATCH -b1").await;
        let seen = session.next_line().await;
        assert_eq!(seen.settled.map(|v| v.state), Some(VerdictState::Device));

        session
            .send(":sender!u@h JOIN #room did:plc:impostor :someone")
            .await;
        session.wait(|e| matches!(e, Event::Joined { .. })).await;
        let bound = session
            ._handle
            .did_maps
            .lock()
            .nick_to_did
            .get("sender")
            .cloned();
        assert_eq!(bound.as_deref(), Some(SIGNER));
    }

    #[tokio::test]
    async fn without_a_key_lookup_there_is_no_verdict() {
        let mut session = Session::open(None, OWN_DID).await;
        let (wire, _) = signed_message(27, "hello");
        session.send(&wire).await;
        let seen = session.next_line().await;
        assert_eq!(seen.delivered, None);
        assert!(seen.msgid.is_some());
    }

    #[test]
    fn a_server_address_gives_its_http_origin() {
        assert_eq!(
            server_http_origin("irc.freeq.at:6697"),
            "https://irc.freeq.at"
        );
        assert_eq!(server_http_origin("irc.freeq.at"), "https://irc.freeq.at");
        assert_eq!(
            server_http_origin("127.0.0.1:6667"),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            server_http_origin("localhost:6667"),
            "http://localhost:8080"
        );
    }

    /// A signed line as the receive path rebuilds it, for the deferral tests.
    fn signed_line(did: &str, msgid: &str) -> crate::verdict::Signed {
        crate::verdict::Signed {
            did: did.to_string(),
            kid: "kid".to_string(),
            sig_tag: "kid:sig".to_string(),
            msgid: msgid.to_string(),
            origin: None,
            doc: crate::verdict::SignedDoc::Chat("{}".to_string()),
        }
    }

    fn checker_for(origin: Option<String>) -> Arc<SignatureChecker> {
        let reader = crate::identity_records::RecordReader::new(
            crate::did::DidResolver::static_map(HashMap::new()),
            freeq_oauth::SharedClient(reqwest::Client::new()),
        );
        Arc::new(SignatureChecker::new(Arc::new(
            crate::key_lookup::KeyLookup::new(reader, origin, std::time::Duration::from_secs(3600))
                .with_retry_delays(Vec::new()),
        )))
    }

    /// A line inside an open batch waits for the batch; one outside, and one
    /// naming a batch that is not open, is checked at once.
    #[tokio::test]
    async fn a_line_in_an_open_batch_holds_its_check_until_the_batch_closes() {
        let (tx, _rx) = mpsc::channel(8);
        let checker = checker_for(None);
        let maps = DidMaps::default();
        let mut batches: DeferredBatches = HashMap::new();
        batches.insert("b1".to_string(), HeldBatch::default());

        let in_batch = "b1".to_string();
        check_now_or_hold(
            &mut batches,
            Some(&in_batch),
            Some(&checker),
            Some(signed_line("did:plc:alice", "m1")),
            None,
            None,
            &maps,
            &tx,
        );
        assert_eq!(batches["b1"].checks.len(), 1, "held on the open batch");

        check_now_or_hold(
            &mut batches,
            None,
            Some(&checker),
            Some(signed_line("did:plc:alice", "m2")),
            None,
            None,
            &maps,
            &tx,
        );
        let unopened = "b2".to_string();
        check_now_or_hold(
            &mut batches,
            Some(&unopened),
            Some(&checker),
            Some(signed_line("did:plc:alice", "m3")),
            None,
            None,
            &maps,
            &tx,
        );
        assert_eq!(
            batches["b1"].checks.len(),
            1,
            "a line outside the batch, and one naming no open batch, are not held"
        );
        assert!(!batches.contains_key("b2"));
    }

    /// A connection that ends with a batch still open starts what it held:
    /// the guard the read loop keeps its batches in does it on drop, so a
    /// `break`, an error returned through `?` and the task being dropped are
    /// all covered. Without it those lines stayed pending for good.
    #[tokio::test]
    async fn dropping_the_read_loops_batches_starts_every_held_check() {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let named = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let (counter, seen) = (asked.clone(), named.clone());
        let router = axum::Router::new().route(
            "/api/v1/records",
            axum::routing::get(
                move |axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>| {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if let Some(dids) = q.get("dids") {
                        seen.lock().push(dids.clone());
                    }
                    async move { axum::Json(serde_json::json!({ "accounts": [] })) }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let (tx, _rx) = mpsc::channel(64);
        let checker = checker_for(Some(base));
        let mut deferred = HeldChecksOnExit {
            batches: HashMap::new(),
            checker: Some(checker.clone()),
            maps: DidMaps::default(),
            event_tx: tx.clone(),
            acts: None,
        };
        // A line held on a batch that never closes.
        deferred
            .batches
            .insert("b1".to_string(), HeldBatch::default());
        let open = "b1".to_string();
        check_now_or_hold(
            &mut deferred.batches,
            Some(&open),
            Some(&checker),
            Some(signed_line("did:plc:alice", "m1")),
            None,
            None,
            &DidMaps::default(),
            &tx,
        );
        assert_eq!(
            deferred.batches["b1"].checks.len(),
            1,
            "held on the open batch"
        );
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "nothing started while the batch is open"
        );

        // The read loop ends: the guard goes out of scope.
        drop(deferred);

        for _ in 0..200 {
            if asked.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            named.lock().first().cloned().unwrap_or_default(),
            "did:plc:alice",
            "the held check was started, prefetching its signer first"
        );
        // This stub serves no account, so the check then falls through on
        // its own, as it would without a home server.
    }

    /// The whole point of holding them: the batch's signers are taken from
    /// the home server in one request, not one per line.
    #[tokio::test]
    async fn a_closed_batch_prefetches_its_signers_in_one_request() {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let named = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let (counter, seen) = (asked.clone(), named.clone());
        let router = axum::Router::new().route(
            "/api/v1/records",
            axum::routing::get(
                move |axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>| {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if let Some(dids) = q.get("dids") {
                        seen.lock().push(dids.clone());
                    }
                    async move { axum::Json(serde_json::json!({ "accounts": [] })) }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let (tx, _rx) = mpsc::channel(64);
        let checker = checker_for(Some(base));
        let held: Vec<HeldCheck> = ["did:plc:alice", "did:plc:bob", "did:plc:alice"]
            .iter()
            .enumerate()
            .map(|(i, did)| HeldCheck {
                signed: signed_line(did, &format!("m{i}")),
                taught: None,
                act: None,
            })
            .collect();
        start_deferred_checks(held, Some(&checker), &DidMaps::default(), &tx);

        for _ in 0..100 {
            if asked.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let first = named.lock().first().cloned().unwrap_or_default();
        assert_eq!(
            first, "did:plc:alice,did:plc:bob",
            "the batch's signers go in one request, each named once"
        );
        // This stub serves no account, so each check then falls through on
        // its own, as it would without a home server. A server that serves
        // them answers all of it in the one request above.
    }

    /// A signed line by `did` under the kid of `seed`'s key.
    fn signed_by(did: &str, seed: u8, msgid: &str) -> crate::verdict::Signed {
        crate::verdict::Signed {
            kid: crate::sigtag::derive_kid_bytes(&public(seed)),
            ..signed_line(did, msgid)
        }
    }

    /// Request counts for a home server serving records and keys.
    #[derive(Default)]
    struct KeyRoutes {
        records: AtomicUsize,
        batch: AtomicUsize,
        kid: AtomicUsize,
        /// The DID/kid pairs each batch key request named.
        named: parking_lot::Mutex<Vec<Vec<String>>>,
        /// Every DID whose records were asked for, on either records route.
        records_of: parking_lot::Mutex<Vec<String>>,
    }

    /// A home server holding no records for any account it is asked for,
    /// and `keys` by (DID, kid) on its batch and per-kid key routes.
    async fn key_routes(keys: HashMap<(String, String), [u8; 32]>) -> (String, Arc<KeyRoutes>) {
        let routes = Arc::new(KeyRoutes::default());
        let keys = Arc::new(keys);
        let (r1, r2, r3, r4) = (
            routes.clone(),
            routes.clone(),
            routes.clone(),
            routes.clone(),
        );
        let (k2, k3) = (keys.clone(), keys);
        let empty = |collection: &str| {
            json!({ collection: {
                "fetched_at": chrono::Utc::now().timestamp(),
                "stale": false,
                "records": [],
                "proofs": [],
            } })
        };
        let router = axum::Router::new()
            .route(
                "/api/v1/records",
                get(
                    move |axum::extract::Query(q): axum::extract::Query<
                        HashMap<String, String>,
                    >| {
                        r1.records.fetch_add(1, Ordering::SeqCst);
                        let collection = q.get("collection").cloned().unwrap_or_default();
                        let dids: Vec<String> = q
                            .get("dids")
                            .map(|d| d.split(',').map(str::to_string).collect())
                            .unwrap_or_default();
                        r1.records_of.lock().extend(dids.iter().cloned());
                        let accounts: Vec<Value> = dids
                            .iter()
                            .map(|did| json!({ "did": did, "collections": empty(&collection) }))
                            .collect();
                        async move { axum::Json(json!({ "accounts": accounts })) }
                    },
                ),
            )
            .route(
                "/api/v1/records/{did}/{collection}",
                get(move |Path((did, _)): Path<(String, String)>| {
                    r4.records_of.lock().push(did.clone());
                    async move {
                        axum::Json(json!({
                            "did": did,
                            "fetched_at": chrono::Utc::now().timestamp(),
                            "stale": false,
                            "records": [],
                        }))
                    }
                }),
            )
            .route(
                "/api/v1/signing-keys",
                get(
                    move |axum::extract::Query(q): axum::extract::Query<
                        HashMap<String, String>,
                    >| {
                        r2.batch.fetch_add(1, Ordering::SeqCst);
                        let pairs: Vec<String> = q
                            .get("keys")
                            .map(|k| k.split(',').map(str::to_string).collect())
                            .unwrap_or_default();
                        r2.named.lock().push(pairs.clone());
                        let found: Vec<Value> = pairs
                            .iter()
                            .filter_map(|pair| {
                                let (did, kid) = pair.split_once('/')?;
                                let key = k2.get(&(did.to_string(), kid.to_string()))?;
                                Some(json!({ "did": did, "kid": kid, "public_key": b64(key) }))
                            })
                            .collect();
                        async move { axum::Json(json!({ "keys": found })) }
                    },
                ),
            )
            .route(
                "/api/v1/signing-keys/{did}/{kid}",
                get(move |Path((did, kid)): Path<(String, String)>| {
                    r3.kid.fetch_add(1, Ordering::SeqCst);
                    let key = k3.get(&(did.clone(), kid.clone())).copied();
                    async move {
                        let key = key.ok_or(StatusCode::NOT_FOUND)?;
                        Ok::<_, StatusCode>(axum::Json(
                            json!({ "did": did, "kid": kid, "public_key": b64(&key) }),
                        ))
                    }
                }),
            );
        (serve(router).await, routes)
    }

    /// Wait for `n` verdict events.
    async fn verdicts(rx: &mut mpsc::Receiver<Event>, n: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut seen = 0;
            while seen < n {
                if let Some(Event::Verdict { .. }) = rx.recv().await {
                    seen += 1;
                }
            }
        })
        .await
        .expect("every held check settled");
    }

    #[tokio::test]
    async fn a_closed_batch_asks_for_its_signers_their_keys_and_the_vouched_accounts_once_more() {
        const A: &str = "did:plc:alice";
        const B: &str = "did:plc:bob";
        const C: &str = "did:plc:carol";
        let keys: HashMap<(String, String), [u8; 32]> = [(A, 41), (B, 42), (A, 44), (C, 43)]
            .into_iter()
            .map(|(did, seed)| {
                (
                    (
                        did.to_string(),
                        crate::sigtag::derive_kid_bytes(&public(seed)),
                    ),
                    public(seed),
                )
            })
            .collect();
        let (base, routes) = key_routes(keys).await;
        let (tx, mut rx) = mpsc::channel(64);
        let checker = checker_for(Some(base));
        let held: Vec<HeldCheck> = [(A, 41), (B, 42), (A, 44), (C, 43), (A, 41)]
            .iter()
            .enumerate()
            .map(|(i, (did, seed))| HeldCheck {
                signed: signed_by(did, *seed, &format!("m{i}")),
                taught: None,
                act: None,
            })
            .collect();
        start_deferred_checks(held, Some(&checker), &DidMaps::default(), &tx);
        verdicts(&mut rx, 5).await;

        // The batch's own records request, then one for the accounts of the
        // keys the server vouched for, in case a record was published since.
        assert_eq!(routes.records.load(Ordering::SeqCst), 2, "records");
        assert_eq!(routes.batch.load(Ordering::SeqCst), 1, "keys");
        assert_eq!(routes.named.lock()[0].len(), 4, "each key named once");
        assert_eq!(
            routes.kid.load(Ordering::SeqCst),
            0,
            "no key asked on its own"
        );
    }

    // ── a line a peer server signed ─────────────────────────────────────

    const RELAYED_SENDER: &str = "did:plc:relayedsender";
    const PEER: &str = "peer.example";
    const PEER_DID: &str = "did:web:peer.example";

    /// A line from RELAYED_SENDER signed with `seed`'s key, tagged with
    /// `peer` as its origin when given. The wire, the msgid and the kid.
    fn relayed(seed: u8, body: &str, peer: Option<&str>) -> (String, String, String) {
        let msgid = crate::chatsig::new_event_id();
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let sig =
            crate::chatsig::ChatDoc::message(RELAYED_SENDER, &msgid, "#room", body).sign(&key);
        let mut tags = HashMap::from([
            ("account".to_string(), RELAYED_SENDER.to_string()),
            ("msgid".to_string(), msgid.clone()),
            (crate::sigtag::SIG_TAG.to_string(), sig),
        ]);
        if let Some(peer) = peer {
            tags.insert("+freeq.at/origin".to_string(), peer.to_string());
        }
        let kid = crate::sigtag::derive_kid_bytes(&public(seed));
        (line(tags, "PRIVMSG", "#room", Some(body)), msgid, kid)
    }

    fn multibase(seed: u8) -> String {
        crate::crypto::PrivateKey::ed25519_from_bytes(&[seed; 32])
            .unwrap()
            .public_key_multibase()
    }

    /// A PDS holding no records for anyone.
    async fn empty_pds() -> String {
        serve(axum::Router::new().route(
            "/xrpc/com.atproto.repo.listRecords",
            get(|| async { axum::Json(json!({ "records": [] })) }),
        ))
        .await
    }

    /// The peer server's did:web document, naming `seed`'s key; its records
    /// are on `pds`, which holds none.
    fn peer_document(seed: u8, pds: &str) -> crate::did::DidDocument {
        crate::did::make_test_did_document_with_pds(PEER_DID, &multibase(seed), Some(pds))
    }

    /// The sender's document: a PDS holding no records, so a miss under the
    /// sender is a miss, not a failure.
    fn sender_document(pds: &str) -> crate::did::DidDocument {
        crate::did::make_test_did_document_with_pds(RELAYED_SENDER, &multibase(99), Some(pds))
    }

    /// The verdict `wire` settles on, on a fresh session with `documents`
    /// resolvable and an origin holding nothing.
    async fn relayed_verdict(
        wire: &str,
        documents: Vec<crate::did::DidDocument>,
    ) -> Option<Verdict> {
        let base = serve_origin(Arc::new(Origin::default())).await;
        let mut session = Session::open(Some(key_lookup(&base, documents)), OWN_DID).await;
        session.send(wire).await;
        session.next_line().await.settled
    }

    #[tokio::test]
    async fn reads_as_the_servers_when_the_peer_servers_own_key_signed_it() {
        let pds = empty_pds().await;
        let (wire, _, kid) = relayed(51, "relayed", Some(PEER));
        assert_eq!(
            relayed_verdict(&wire, vec![peer_document(51, &pds)]).await,
            Some(plain_verdict(VerdictState::Server, Some(kid)))
        );
    }

    #[tokio::test]
    async fn stays_unverifiable_when_the_peer_servers_key_is_not_the_one_that_signed() {
        let pds = empty_pds().await;
        let (wire, _, kid) = relayed(52, "relayed", Some(PEER));
        assert_eq!(
            relayed_verdict(&wire, vec![peer_document(51, &pds)]).await,
            Some(plain_verdict(VerdictState::Unverifiable, Some(kid)))
        );
    }

    #[tokio::test]
    async fn stays_unverifiable_when_an_origin_tag_names_a_server_whose_key_did_not_sign_it() {
        let pds = empty_pds().await;
        // Signed by some key of the sender's own, tagged with a server it
        // never passed through.
        let (wire, _, _) = relayed(53, "not relayed at all", Some(PEER));
        assert_eq!(
            relayed_verdict(&wire, vec![peer_document(51, &pds)])
                .await
                .map(|v| v.state),
            Some(VerdictState::Unverifiable)
        );
    }

    #[tokio::test]
    async fn remembers_a_missing_server_key_like_any_miss() {
        let pds = empty_pds().await;
        let origin = Arc::new(Origin::default());
        let base = serve_origin(origin.clone()).await;
        let resolver = crate::did::DidResolver::static_map(
            [peer_document(51, &pds), sender_document(&pds)]
                .into_iter()
                .map(|d| (d.id.clone(), d))
                .collect(),
        );
        let reader = crate::identity_records::RecordReader::new(
            resolver,
            freeq_oauth::SharedClient(reqwest::Client::new()),
        );
        // Short retries: the first line's sender miss is asked again, as any
        // fresh line's is, before it is remembered.
        let lookup = Arc::new(
            crate::key_lookup::KeyLookup::new(
                reader,
                Some(base),
                std::time::Duration::from_secs(3600),
            )
            .with_retry_delays(vec![
                std::time::Duration::from_millis(10),
                std::time::Duration::from_millis(20),
                std::time::Duration::from_millis(30),
            ]),
        );
        let mut session = Session::open(Some(lookup), OWN_DID).await;
        let (first, _, _) = relayed(52, "one", Some(PEER));
        let (second, _, _) = relayed(52, "two", Some(PEER));
        session.send(&first).await;
        session.next_line().await;
        let asked = origin.key_reads.load(Ordering::SeqCst);
        session.send(&second).await;
        assert_eq!(
            session.next_line().await.settled.map(|v| v.state),
            Some(VerdictState::Unverifiable)
        );
        assert_eq!(
            origin.key_reads.load(Ordering::SeqCst),
            asked,
            "the second line asks nothing"
        );
    }

    #[tokio::test]
    async fn still_retries_a_federated_users_key_that_reaches_the_server_after_the_line() {
        let pds = empty_pds().await;
        let origin = Arc::new(Origin::default());
        let base = serve_origin(origin.clone()).await;
        let lookup = key_lookup(&base, vec![peer_document(51, &pds), sender_document(&pds)]);
        let mut session = Session::open(Some(lookup), OWN_DID).await;
        let (wire, _, kid) = relayed(54, "from a federated user", Some(PEER));
        // The server copies the key from the peer 2.5 s after the line
        // arrives.
        let later = origin.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
            later.hold(RELAYED_SENDER, public(54), None);
        });
        session.send(&wire).await;
        let delivered = session.next_delivered().await;
        assert_eq!(delivered.map(|v| v.state), Some(VerdictState::Pending));
        let settled = session.next_verdict_within(12).await;
        assert_eq!(
            settled,
            Verdict {
                state: VerdictState::Device,
                layer: Some(KeyLayer::Vouched),
                kid: Some(kid),
                key_source: Some(crate::key_lookup::KeySource::OriginServer),
            }
        );
    }

    #[tokio::test]
    async fn gives_a_server_signed_relayed_line_the_server_verdict_without_waiting_out_the_retries()
    {
        let pds = empty_pds().await;
        let base = serve_origin(Arc::new(Origin::default())).await;
        // The default retries: 2, 6 and 15 seconds.
        let lookup = key_lookup(&base, vec![peer_document(51, &pds), sender_document(&pds)]);
        let mut session = Session::open(Some(lookup), OWN_DID).await;
        let (wire, _, kid) = relayed(51, "signed by the peer", Some(PEER));
        session.send(&wire).await;
        session.next_delivered().await;
        let started = std::time::Instant::now();
        let settled = session.next_verdict_within(5).await;
        assert!(
            started.elapsed() < std::time::Duration::from_millis(1_500),
            "settled in {:?}",
            started.elapsed()
        );
        assert_eq!(settled, plain_verdict(VerdictState::Server, Some(kid)));
    }

    #[tokio::test]
    async fn is_not_looked_up_under_a_server_without_the_tag() {
        let pds = empty_pds().await;
        let (wire, _, _) = relayed(51, "no tag", None);
        assert_eq!(
            relayed_verdict(&wire, vec![peer_document(51, &pds)])
                .await
                .map(|v| v.state),
            Some(VerdictState::Unverifiable)
        );
    }

    /// A relayed line as the receive path rebuilds it: RELAYED_SENDER's,
    /// signed with `seed`'s key, from `peer`.
    fn relayed_signed(seed: u8, body: &str, peer: &str) -> crate::verdict::Signed {
        let msgid = crate::chatsig::new_event_id();
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let doc = crate::chatsig::ChatDoc::message(RELAYED_SENDER, &msgid, "#room", body);
        let (sig_tag, canonical) = (doc.sign(&key), doc.canonical());
        crate::verdict::Signed {
            did: RELAYED_SENDER.to_string(),
            kid: crate::sigtag::derive_kid_bytes(&public(seed)),
            sig_tag,
            msgid,
            origin: Some(peer.to_string()),
            doc: crate::verdict::SignedDoc::Chat(canonical),
        }
    }

    /// The next verdict event.
    async fn next_verdict(rx: &mut mpsc::Receiver<Event>) -> Verdict {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Some(Event::Verdict { verdict, .. }) = rx.recv().await {
                    return verdict;
                }
            }
        })
        .await
        .expect("a verdict")
    }

    #[tokio::test]
    async fn sends_one_key_request_when_two_batches_naming_the_same_key_close_together() {
        const A: &str = "did:plc:alice";
        let kid = crate::sigtag::derive_kid_bytes(&public(41));
        let (base, routes) =
            key_routes(HashMap::from([((A.to_string(), kid.clone()), public(41))])).await;
        let (tx, mut rx) = mpsc::channel(64);
        let checker = checker_for(Some(base));
        for batch in ["h1", "h2"] {
            let held = vec![HeldCheck {
                signed: signed_by(A, 41, batch),
                taught: None,
                act: None,
            }];
            start_deferred_checks(held, Some(&checker), &DidMaps::default(), &tx);
        }
        verdicts(&mut rx, 2).await;
        assert_eq!(routes.batch.load(Ordering::SeqCst), 1, "keys");
        assert_eq!(
            routes.kid.load(Ordering::SeqCst),
            0,
            "no key asked on its own"
        );
    }

    #[tokio::test]
    async fn prefetches_a_relayed_line_in_a_history_batch_under_the_peer_server_too_in_one_request()
    {
        let signed = relayed_signed(51, "signed by the peer", PEER);
        let kid = signed.kid.clone();
        let (base, routes) = key_routes(HashMap::from([(
            (PEER_DID.to_string(), kid.clone()),
            public(51),
        )]))
        .await;
        let (tx, mut rx) = mpsc::channel(64);
        let checker = checker_for(Some(base));
        let held = vec![HeldCheck {
            signed,
            taught: None,
            act: None,
        }];
        start_deferred_checks(held, Some(&checker), &DidMaps::default(), &tx);
        assert_eq!(
            next_verdict(&mut rx).await,
            plain_verdict(VerdictState::Server, Some(kid.clone()))
        );
        assert_eq!(
            *routes.named.lock(),
            vec![vec![
                format!("{RELAYED_SENDER}/{kid}"),
                format!("{PEER_DID}/{kid}")
            ]]
        );
        assert_eq!(
            routes.kid.load(Ordering::SeqCst),
            0,
            "no key asked on its own"
        );
    }

    #[tokio::test]
    async fn asks_for_no_device_records_of_a_peer_server() {
        let signed = relayed_signed(51, "signed by the peer", PEER);
        let kid = signed.kid.clone();
        let (base, routes) = key_routes(HashMap::from([(
            (PEER_DID.to_string(), kid.clone()),
            public(51),
        )]))
        .await;
        let (tx, mut rx) = mpsc::channel(64);
        let checker = checker_for(Some(base));
        spawn_verdict_check(
            Some(&checker),
            Some(signed),
            None,
            None,
            &DidMaps::default(),
            &tx,
        );
        assert_eq!(
            next_verdict(&mut rx).await,
            plain_verdict(VerdictState::Server, Some(kid))
        );
        assert!(
            !routes.records_of.lock().iter().any(|did| did == PEER_DID),
            "records asked for: {:?}",
            routes.records_of.lock()
        );
    }

    // ── task events and rulings ──────────────────────────────────────────

    /// Seed 90's did:key: her openers check under the key her DID is.
    const ALICE: &str = "did:key:z6MkfMo6gxqdBhaHMNnmfhgZFBjpCDTkmJMJLoypsBZS9PwD";
    const REFEREE: &str = "did:web:referee.example";
    const TASK_ROOM: &str = "#tasks";

    /// A task event signed with `seed`'s key under `signer`, on the wire to
    /// TASK_ROOM: the opener of a handoff when `task` is `None`, else `verb`
    /// on that task. Returns the line and its event id.
    fn task_event(
        seed: u8,
        signer: &str,
        verb: &str,
        task: Option<&str>,
        extra: &[(&str, &str)],
    ) -> (String, String) {
        let venue = crate::chatsig::channel_venue(TASK_ROOM);
        task_event_for(seed, signer, verb, task, extra, &venue, TASK_ROOM)
    }

    /// [`task_event`], signed for `venue` and on the wire to `target`.
    fn task_event_for(
        seed: u8,
        signer: &str,
        verb: &str,
        task: Option<&str>,
        extra: &[(&str, &str)],
        venue: &str,
        target: &str,
    ) -> (String, String) {
        let id = crate::chatsig::new_event_id();
        task_event_as(seed, signer, verb, task, extra, venue, target, &id)
    }

    /// [`task_event_for`], under the event id `id`.
    #[allow(clippy::too_many_arguments)]
    fn task_event_as(
        seed: u8,
        signer: &str,
        verb: &str,
        task: Option<&str>,
        extra: &[(&str, &str)],
        venue: &str,
        target: &str,
        id: &str,
    ) -> (String, String) {
        let id = id.to_string();
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let mut tags = vec![
            ("+freeq.at/act", "handoff"),
            ("+freeq.at/act-verb", verb),
            ("+freeq.at/from", signer),
        ];
        if let Some(task) = task {
            tags.push(("+freeq.at/act-id", task));
        }
        tags.extend_from_slice(extra);
        let sig = crate::act::sign_act(tags.clone(), venue, &id, &key).unwrap();
        let mut wire: HashMap<String, String> = tags
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        wire.insert(crate::sigtag::SIG_TAG.to_string(), sig);
        wire.insert(crate::chatsig::EVENT_ID_TAG.to_string(), id.clone());
        (line(wire, "TAGMSG", target, None), id)
    }

    /// An opener by ALICE naming `home` as its referee.
    fn refereed_opener(home: &str) -> (String, String) {
        task_event(90, ALICE, "offer", None, &[("+freeq.at/act-home", home)])
    }

    /// `line` inside the history batch `batch`.
    fn in_batch(batch: &str, line: &str) -> String {
        format!("@batch={batch};{}", &line[1..])
    }

    /// A referee's own site: its key list on loopback, answering each key in
    /// `listed` with its removal date, after `delay_ms`, or with `status`
    /// while set; `reads` counts the reads.
    struct Site {
        base: String,
        status: Arc<parking_lot::Mutex<Option<u16>>>,
        reads: Arc<AtomicUsize>,
    }

    async fn serve_site(listed: Vec<([u8; 32], Option<i64>)>, delay_ms: u64) -> Site {
        use axum::response::IntoResponse;
        let keys: Vec<Value> = listed
            .iter()
            .map(|(key, removed_at)| {
                json!({
                    "kid": crate::sigtag::derive_kid_bytes(key),
                    "public_key": b64(key),
                    "removed_at": removed_at,
                })
            })
            .collect();
        let status: Arc<parking_lot::Mutex<Option<u16>>> = Default::default();
        let reads: Arc<AtomicUsize> = Default::default();
        let (st, rd) = (status.clone(), reads.clone());
        let base = serve(axum::Router::new().route(
            "/api/v1/signing-keys/{did}",
            get(move |Path(did): Path<String>| {
                rd.fetch_add(1, Ordering::SeqCst);
                let (keys, status) = (keys.clone(), *st.lock());
                async move {
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    match status {
                        Some(status) => StatusCode::from_u16(status).unwrap().into_response(),
                        None => axum::Json(json!({ "did": did, "keys": keys })).into_response(),
                    }
                }
            }),
        ))
        .await;
        Site {
            base,
            status,
            reads,
        }
    }

    /// A session whose lookup reads a referee's key list at `site`, with
    /// the miss retries off.
    async fn session_with_site(origin: Origin, site: &Site) -> (Session, Arc<Origin>) {
        session_with_site_welcomed(origin, site, "127.0.0.1").await
    }

    /// [`session_with_site`], welcomed under `welcome`.
    async fn session_with_site_welcomed(
        origin: Origin,
        site: &Site,
        welcome: &str,
    ) -> (Session, Arc<Origin>) {
        session_with_site_as(origin, site, welcome, 3600).await
    }

    /// [`session_with_site`], its key lookup's ttl `ttl_secs` seconds.
    async fn session_with_site_ttl(
        origin: Origin,
        site: &Site,
        ttl_secs: u64,
    ) -> (Session, Arc<Origin>) {
        session_with_site_as(origin, site, "127.0.0.1", ttl_secs).await
    }

    /// [`session_with_site_welcomed`], its key lookup's ttl `ttl_secs`
    /// seconds.
    async fn session_with_site_as(
        origin: Origin,
        site: &Site,
        welcome: &str,
        ttl_secs: u64,
    ) -> (Session, Arc<Origin>) {
        // ALICE's openers check: an opener names its referee only then.
        origin.hold(ALICE, public(90), None);
        let origin = Arc::new(origin);
        let base = serve_origin(origin.clone()).await;
        let reader = crate::identity_records::RecordReader::new(
            crate::did::DidResolver::static_map(HashMap::new()),
            freeq_oauth::SharedClient(reqwest::Client::new()),
        );
        let site = site.base.clone();
        let lookup = crate::key_lookup::KeyLookup::new(
            reader,
            Some(base),
            std::time::Duration::from_secs(ttl_secs),
        )
        .with_retry_delays(Vec::new())
        .with_own_host_base(move |_| site.clone());
        (
            Session::open_welcomed(Some(Arc::new(lookup)), OWN_DID, welcome).await,
            origin,
        )
    }

    /// One event as it went up, in order.
    #[derive(Debug, Clone, PartialEq)]
    enum Up {
        Act {
            id: String,
            verdict: Option<VerdictState>,
            ruling: Option<crate::verdict::RulingCheck>,
        },
        TagMsg {
            id: String,
            verdict: Option<VerdictState>,
        },
        Verdict {
            id: String,
            verdict: VerdictState,
        },
    }

    impl Session {
        /// Every task-event, TAGMSG and verdict event that goes up within
        /// `ms` of now, in order.
        async fn ups_within(&mut self, ms: u64) -> Vec<Up> {
            let mut ups = Vec::new();
            let _ = tokio::time::timeout(std::time::Duration::from_millis(ms), async {
                while let Some(event) = self.events.recv().await {
                    ups.extend(up_of(event));
                }
            })
            .await;
            ups
        }

        /// Events as they go up, until the Act for `id` has; panics after
        /// `secs`.
        async fn ups_until_act(&mut self, id: &str, secs: u64) -> Vec<Up> {
            let mut ups = Vec::new();
            tokio::time::timeout(std::time::Duration::from_secs(secs), async {
                loop {
                    let event = self.events.recv().await.expect("the session ended");
                    let up = up_of(event);
                    let done = matches!(&up, Some(Up::Act { id: got, .. }) if got == id);
                    ups.extend(up);
                    if done {
                        return;
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("no Act for {id} in {secs} s; went up: {ups:?}"));
            ups
        }

        /// The ruling result the Act for `id` went up with.
        async fn ruling_of(&mut self, id: &str) -> Option<crate::verdict::RulingCheck> {
            match self.ups_until_act(id, 5).await.pop() {
                Some(Up::Act { ruling, .. }) => ruling,
                other => panic!("{other:?}"),
            }
        }

        /// What the ruling `id` on `task` went up with, `None` when it never
        /// went up: a move on the task sent after it waits behind it, so once
        /// the move is up the ruling has been settled.
        async fn went_up_as(
            &mut self,
            id: &str,
            task: &str,
        ) -> Option<Option<crate::verdict::RulingCheck>> {
            let (claim, claim_id) = task_event(90, ALICE, "claim", Some(task), &[]);
            self.send(&claim).await;
            self.ups_until_act(&claim_id, 5)
                .await
                .into_iter()
                .find_map(|up| match up {
                    Up::Act {
                        id: got, ruling, ..
                    } if got == id => Some(ruling),
                    _ => None,
                })
        }
    }

    fn up_of(event: Event) -> Option<Up> {
        let id = |tags: &HashMap<String, String>| {
            tags.get(crate::chatsig::EVENT_ID_TAG)
                .cloned()
                .unwrap_or_default()
        };
        match event {
            Event::Act {
                event_id,
                verdict,
                ruling,
                ..
            } => Some(Up::Act {
                id: event_id,
                verdict: verdict.map(|v| v.state),
                ruling,
            }),
            Event::TagMsg { tags, verdict, .. } => Some(Up::TagMsg {
                id: id(&tags),
                verdict: verdict.map(|v| v.state),
            }),
            Event::Verdict { msgid, verdict } => Some(Up::Verdict {
                id: msgid,
                verdict: verdict.state,
            }),
            _ => None,
        }
    }

    /// Where `want` sits in `ups`.
    fn at(ups: &[Up], want: impl Fn(&Up) -> bool) -> usize {
        ups.iter()
            .position(want)
            .unwrap_or_else(|| panic!("not in {ups:?}"))
    }

    fn act_of(id: &str) -> impl Fn(&Up) -> bool + '_ {
        move |up| matches!(up, Up::Act { id: got, .. } if got == id)
    }

    fn tagmsg_of(id: &str) -> impl Fn(&Up) -> bool + '_ {
        move |up| matches!(up, Up::TagMsg { id: got, .. } if got == id)
    }

    fn verdict_of(id: &str) -> impl Fn(&Up) -> bool + '_ {
        move |up| matches!(up, Up::Verdict { id: got, .. } if got == id)
    }

    #[tokio::test]
    async fn a_task_event_that_is_no_ruling_goes_up_before_its_tagmsg_and_its_verdict_follows() {
        // A poster whose key the origin answers, slowly, so the verdict
        // follows the event.
        const POSTER: &str = "did:plc:poster";
        let origin = Origin {
            delay_ms: 200,
            ..Default::default()
        };
        origin.hold(POSTER, public(90), None);
        let base = serve_origin(Arc::new(origin)).await;
        let mut session = Session::open(Some(key_lookup(&base, vec![])), OWN_DID).await;
        let (opener, id) = task_event(90, POSTER, "offer", None, &[]);
        session.send(&opener).await;
        let mut ups = session.ups_within(100).await;
        assert_eq!(
            ups,
            vec![
                Up::Act {
                    id: id.clone(),
                    verdict: Some(VerdictState::Pending),
                    ruling: None,
                },
                Up::TagMsg {
                    id: id.clone(),
                    verdict: Some(VerdictState::Pending),
                },
            ],
            "at once, pending, before its TAGMSG"
        );
        ups.extend(session.ups_within(2_000).await);
        assert_eq!(
            ups.last(),
            Some(&Up::Verdict {
                id,
                verdict: VerdictState::Device
            })
        );
    }

    #[tokio::test]
    async fn a_ruling_goes_up_once_checked_when_it_counts_and_never_when_it_fails() {
        use crate::verdict::RulingCheck;
        let old = Some(1_600_000_000);
        // (what the referee lists, who signs, with which key, what it comes to)
        let cases: Vec<(Vec<([u8; 32], Option<i64>)>, &str, u8, RulingCheck)> = vec![
            (vec![(public(91), None)], REFEREE, 91, RulingCheck::Counts),
            (
                vec![(public(91), None)],
                "did:web:other.example",
                91,
                RulingCheck::Fails,
            ),
            (vec![(public(93), None)], REFEREE, 91, RulingCheck::Fails),
            (vec![(public(91), old)], REFEREE, 91, RulingCheck::Fails),
        ];
        for (listed, signer, seed, expected) in cases {
            let site = serve_site(listed, 300).await;
            let (mut session, _) = session_with_site(Origin::default(), &site).await;
            let (opener, task) = refereed_opener(REFEREE);
            let (ruling, id) = task_event(seed, signer, "expire", Some(&task), &[]);
            session.send(&opener).await;
            session.send(&ruling).await;
            if expected == RulingCheck::Fails {
                assert_eq!(
                    session.went_up_as(&id, &task).await,
                    None,
                    "{signer} {seed}: never goes up"
                );
                continue;
            }
            let ups = session.ups_until_act(&id, 5).await;
            assert!(
                at(&ups, tagmsg_of(&id)) < at(&ups, act_of(&id)),
                "waits for its check: {ups:?}"
            );
            assert_eq!(
                ups.last(),
                Some(&Up::Act {
                    id: id.clone(),
                    verdict: Some(VerdictState::Unverifiable),
                    ruling: Some(expected),
                }),
                "{signer} {seed}"
            );
        }
    }

    #[tokio::test]
    async fn a_ruling_cannot_be_checked_when_its_referee_cannot_answer_or_none_is_named() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        *site.status.lock() = Some(503);
        let (mut session, _) = session_with_site(Origin::default(), &site).await;
        let (opener, task) = refereed_opener(REFEREE);
        let (ruling, id) = task_event(91, REFEREE, "confirm", Some(&task), &[]);
        session.send(&opener).await;
        session.send(&ruling).await;
        assert_eq!(
            session.ruling_of(&id).await,
            Some(crate::verdict::RulingCheck::CannotCheck)
        );
        *site.status.lock() = None;
        let (opener, task) = task_event(90, ALICE, "offer", None, &[]);
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&opener).await;
        session.send(&ruling).await;
        assert_eq!(
            session.ruling_of(&id).await,
            Some(crate::verdict::RulingCheck::CannotCheck),
            "a task naming no referee"
        );
    }

    /// "Signed by the server" is a chat verdict: a person's task message
    /// signed with the connected server's key reads invalid, before the
    /// server's key set is known and after, while the server's own ruling
    /// under that key keeps the server verdict.
    #[tokio::test]
    async fn a_persons_task_message_signed_with_the_servers_key_is_invalid() {
        use crate::verdict::RulingCheck;
        let origin = Origin {
            server_keys: vec![public(94)],
            ..Default::default()
        };
        let site = serve_site(vec![], 0).await;
        let (mut session, _) = session_with_site(origin, &site).await;
        let (opener, task) = refereed_opener(SERVER_DID);
        session.send(&opener).await;
        for verb in ["claim", "progress"] {
            let (line, id) = task_event(94, ALICE, verb, Some(&task), &[]);
            session.send(&line).await;
            let mut ups = session.ups_until_act(&id, 5).await;
            ups.extend(session.ups_within(300).await);
            let settled = ups.iter().rev().find_map(|up| match up {
                Up::Verdict { id: got, verdict } if got == &id => Some(*verdict),
                Up::Act {
                    id: got,
                    verdict: Some(v),
                    ..
                } if got == &id && *v != VerdictState::Pending => Some(*v),
                _ => None,
            });
            assert_eq!(settled, Some(VerdictState::Invalid), "{verb}: {ups:?}");
        }
        let (expire, expire_id) = task_event(94, SERVER_DID, "expire", Some(&task), &[]);
        session.send(&expire).await;
        let ups = session.ups_until_act(&expire_id, 5).await;
        assert_eq!(
            ups.last(),
            Some(&Up::Act {
                id: expire_id,
                verdict: Some(VerdictState::Server),
                ruling: Some(RulingCheck::Counts),
            }),
            "the server's own ruling"
        );
    }

    /// A live opening post signed with the connected server's key, delivered
    /// with a final verdict once the server's set is known, reads invalid
    /// and names no referee.
    #[tokio::test]
    async fn an_opener_signed_with_the_servers_key_names_no_referee() {
        use crate::verdict::RulingCheck;
        let origin = Origin {
            server_keys: vec![public(94)],
            ..Default::default()
        };
        let site = serve_site(vec![(public(91), None)], 0).await;
        let (mut session, _) = session_with_site(origin, &site).await;
        // A first line reads the server's set, so the opener's verdict is
        // decided as it is delivered.
        let (warm, warm_task) = refereed_opener(REFEREE);
        session.send(&warm).await;
        session.ups_until_act(&warm_task, 5).await;
        session.ups_within(300).await;
        let (opener, task) =
            task_event(94, ALICE, "offer", None, &[("+freeq.at/act-home", REFEREE)]);
        session.send(&opener).await;
        let ups = session.ups_until_act(&task, 5).await;
        assert_eq!(
            ups.last(),
            Some(&Up::Act {
                id: task.clone(),
                verdict: Some(VerdictState::Invalid),
                ruling: None,
            }),
            "delivered final"
        );
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&ruling).await;
        assert_ne!(
            session.went_up_as(&id, &task).await,
            Some(Some(RulingCheck::Counts))
        );
    }

    /// After the connected server rotates its key, a re-read of its key set
    /// that fails cannot tell whether the new key is its own: the ruling
    /// cannot be checked, and the next ruling under that key reads again.
    #[tokio::test]
    async fn a_failed_reread_of_the_servers_key_set_cannot_check_and_is_tried_again() {
        use crate::verdict::RulingCheck;
        let origin = Origin {
            server_keys: vec![public(94)],
            ..Default::default()
        };
        let site = serve_site(vec![], 0).await;
        let (mut session, origin) = session_with_site(origin, &site).await;
        let (opener, task) = refereed_opener(SERVER_DID);
        session.send(&opener).await;
        let (old, old_id) = task_event(94, SERVER_DID, "confirm", Some(&task), &[]);
        session.send(&old).await;
        assert_eq!(
            session.ruling_of(&old_id).await,
            Some(RulingCheck::Counts),
            "the old key"
        );
        // The server rotates to 95; its key set cannot be read for now.
        origin.rotated_keys.lock().push(public(95));
        *origin.set_status.lock() = Some(503);
        let (new, new_id) = task_event(95, SERVER_DID, "expire", Some(&task), &[]);
        session.send(&new).await;
        assert_eq!(
            session.ruling_of(&new_id).await,
            Some(RulingCheck::CannotCheck),
            "the new key, its re-read failing"
        );
        *origin.set_status.lock() = None;
        let (again, again_id) = task_event(95, SERVER_DID, "confirm", Some(&task), &[]);
        session.send(&again).await;
        assert_eq!(
            session.ruling_of(&again_id).await,
            Some(RulingCheck::Counts),
            "the new key, the server answering again"
        );
    }

    /// Two rulings under one new key, checked at once while the key set is
    /// read again: the second waits for that read rather than answering
    /// before it, and the set is read again once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_rulings_under_one_new_server_key_share_its_reread() {
        let origin = Arc::new(Origin {
            server_keys: vec![public(94)],
            set_delay_ms: 300,
            ..Default::default()
        });
        let base = serve_origin(origin.clone()).await;
        let checker = checker_for(Some(base));
        checker.fetch_server_keys(false).await;
        origin.rotated_keys.lock().push(public(95));
        let kid = crate::sigtag::derive_kid_bytes(&public(95));
        let asks: Vec<_> = (0..8)
            .map(|_| {
                let (checker, kid) = (checker.clone(), kid.clone());
                tokio::spawn(async move { checker.server_ruling_key(SERVER_DID, &kid).await })
            })
            .collect();
        for ask in asks {
            assert!(matches!(
                ask.await.unwrap(),
                Some(crate::key_lookup::OwnHostAnswer::Listed { .. })
            ));
        }
        assert_eq!(
            origin.set_reads.load(Ordering::SeqCst),
            2,
            "read, then read again once"
        );
    }

    #[tokio::test]
    async fn the_connected_servers_own_ruling_counts_only_before_its_key_was_retired() {
        for (removed_at, expected) in [
            (None, Some(Some(crate::verdict::RulingCheck::Counts))),
            // Failing: never goes up.
            (Some(1_600_000_000), None),
        ] {
            let origin = Origin {
                server_keys: vec![public(94)],
                server_removed_at: removed_at,
                ..Default::default()
            };
            let site = serve_site(vec![], 0).await;
            let (mut session, _) = session_with_site(origin, &site).await;
            let (opener, task) = refereed_opener(SERVER_DID);
            let (ruling, id) = task_event(94, SERVER_DID, "confirm", Some(&task), &[]);
            session.send(&opener).await;
            session.send(&ruling).await;
            assert_eq!(
                session.went_up_as(&id, &task).await,
                expected,
                "{removed_at:?}"
            );
            assert_eq!(
                site.reads.load(Ordering::SeqCst),
                0,
                "its own set, not a site"
            );
        }
    }

    /// A connected server that claims a name other than the host it was
    /// reached at is not that name's own site: a ruling under that name is
    /// checked against the name's own key list, not the connected server's
    /// keys.
    #[tokio::test]
    async fn a_connected_server_claiming_another_name_does_not_vouch_for_its_rulings() {
        const CLAIMED: &str = "did:web:server.test";
        let origin = Origin {
            server_keys: vec![public(94)],
            claims: Some(CLAIMED),
            ..Default::default()
        };
        // The claimed name's own site lists nothing.
        let site = serve_site(vec![], 0).await;
        let (mut session, _) = session_with_site_welcomed(origin, &site, "server.test").await;
        let (opener, task) = refereed_opener(CLAIMED);
        let (ruling, id) = task_event(94, CLAIMED, "confirm", Some(&task), &[]);
        session.send(&opener).await;
        session.send(&ruling).await;
        assert_eq!(
            session.went_up_as(&id, &task).await,
            None,
            "its own keys do not count for the name it claims: it never goes up"
        );
        assert_eq!(
            site.reads.load(Ordering::SeqCst),
            1,
            "the name's own site was read"
        );
    }

    /// The connected host is the referee's own host, but its key set is
    /// published under another name: the set does not answer for the
    /// referee, so the referee's own site is asked, as for any referee.
    #[tokio::test]
    async fn a_referees_host_whose_key_set_names_another_did_is_asked_as_its_own_site() {
        let origin = Origin {
            server_keys: vec![public(94)],
            claims: Some("did:web:elsewhere.example"),
            ..Default::default()
        };
        let site = serve_site(vec![(public(94), None)], 0).await;
        let (mut session, _) = session_with_site(origin, &site).await;
        let (opener, task) = refereed_opener(SERVER_DID);
        let (ruling, id) = task_event(94, SERVER_DID, "confirm", Some(&task), &[]);
        session.send(&opener).await;
        session.send(&ruling).await;
        assert_eq!(
            session.ruling_of(&id).await,
            Some(crate::verdict::RulingCheck::Counts),
            "the referee's own site lists the key"
        );
        assert_eq!(site.reads.load(Ordering::SeqCst), 1, "and was read");
    }

    #[tokio::test]
    async fn an_event_behind_a_waiting_ruling_goes_up_after_it_and_another_task_does_not_wait() {
        let site = serve_site(vec![(public(91), None)], 500).await;
        let origin = Origin::default();
        origin.hold(ALICE, public(90), None);
        let (mut session, _) = session_with_site(origin, &site).await;
        let (opener_a, task_a) = refereed_opener(REFEREE);
        let (ruling, ruling_id) = task_event(91, REFEREE, "expire", Some(&task_a), &[]);
        let (claim, claim_id) = task_event(90, ALICE, "claim", Some(&task_a), &[]);
        let (opener_b, task_b) = task_event(90, ALICE, "offer", None, &[]);
        for line in [&opener_a, &ruling, &claim, &opener_b] {
            session.send(line).await;
        }
        let mut ups = session.ups_until_act(&claim_id, 5).await;
        ups.extend(session.ups_within(500).await);
        let acts: Vec<&str> = ups
            .iter()
            .filter_map(|up| match up {
                Up::Act { id, .. } => Some(id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(acts, vec![&task_a, &task_b, &ruling_id, &claim_id]);
        assert!(
            at(&ups, act_of(&claim_id)) < at(&ups, verdict_of(&claim_id)),
            "the claim's verdict follows its Act: {ups:?}"
        );
        assert!(matches!(
            ups[at(&ups, act_of(&claim_id))],
            Up::Act { ruling: None, .. }
        ));
    }

    #[tokio::test]
    async fn a_ruling_whose_check_outlasts_the_wait_goes_up_with_its_settled_verdict() {
        RULING_WAIT_FOR_TEST.with(|w| w.set(Some(std::time::Duration::from_millis(400))));
        let site = serve_site(vec![(public(91), None)], 4_000).await;
        let origin = Origin::default();
        origin.hold(REFEREE, public(91), None);
        let (mut session, _) = session_with_site(origin, &site).await;
        let (opener, task) = refereed_opener(REFEREE);
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&opener).await;
        session.send(&ruling).await;
        let ups = session.ups_until_act(&id, 2).await;
        assert_eq!(
            ups.last(),
            Some(&Up::Act {
                id,
                verdict: Some(VerdictState::Device),
                ruling: Some(crate::verdict::RulingCheck::CannotCheck),
            }),
            "the settled verdict, not pending"
        );
    }

    /// The opener's history as the task route answers it.
    fn history_of(home: &str, task: &str) -> Value {
        history_in(home, task, &crate::chatsig::channel_venue(TASK_ROOM))
    }

    /// The opener's history, its opener ALICE's, signed, posted to `venue`.
    fn history_in(home: &str, task: &str, venue: &str) -> Value {
        let (opener, _) = served_as(
            90,
            ALICE,
            "offer",
            None,
            &[("+freeq.at/act-home", home)],
            venue,
            task,
        );
        json!({ "act_id": task, "events": [opener] })
    }

    #[tokio::test]
    async fn a_slow_history_read_and_a_slow_referee_read_still_finish_inside_the_wait() {
        let site = serve_site(vec![(public(91), None)], 4_500).await;
        let task = crate::chatsig::new_event_id();
        let origin = Origin {
            bearer: Some("sekrit"),
            action_delay_ms: 3_500,
            ..Default::default()
        };
        origin
            .actions
            .lock()
            .insert(task.clone(), history_of(REFEREE, &task));
        let (mut session, origin) = session_with_site(origin, &site).await;
        session.send(":srv NOTICE * :API-BEARER sekrit").await;
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        let sent = std::time::Instant::now();
        session.send(&ruling).await;
        let ups = session.ups_until_act(&id, 12).await;
        assert!(matches!(
            ups.last(),
            Some(Up::Act {
                ruling: Some(crate::verdict::RulingCheck::Counts),
                ..
            })
        ));
        assert!(sent.elapsed() < RULING_CHECK_WAIT, "{:?}", sent.elapsed());
        assert_eq!(origin.action_reads.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_failed_history_read_is_read_again_and_concurrent_ones_share_a_read() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let task = crate::chatsig::new_event_id();
        let origin = Origin {
            action_delay_ms: 200,
            ..Default::default()
        };
        origin
            .actions
            .lock()
            .insert(task.clone(), history_of(REFEREE, &task));
        *origin.action_status.lock() = Some(500);
        let (mut session, origin) = session_with_site(origin, &site).await;
        // Two rulings at once share the failed read. With no opener the
        // app cannot know the referee: both are hidden, and the move behind
        // them goes on.
        let (first, first_id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        let (second, second_id) = task_event(91, REFEREE, "confirm", Some(&task), &[]);
        let (claim, claim_id) = task_event(90, ALICE, "claim", Some(&task), &[]);
        session.send(&first).await;
        session.send(&second).await;
        session.send(&claim).await;
        let ups = session.ups_until_act(&claim_id, 5).await;
        for id in [&first_id, &second_id] {
            assert!(
                !ups.iter()
                    .any(|up| matches!(up, Up::Act { id: got, .. } if got == id)),
                "hidden: {ups:?}"
            );
        }
        assert_eq!(origin.action_reads.load(Ordering::SeqCst), 1, "one read");
        // Not remembered: the next ruling reads again.
        *origin.action_status.lock() = None;
        let (third, third_id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&third).await;
        assert_eq!(
            session.ruling_of(&third_id).await,
            Some(crate::verdict::RulingCheck::Counts)
        );
        assert_eq!(origin.action_reads.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_ruling_in_a_history_batch_waits_for_the_batch_to_close() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let (mut session, _) = session_with_site(Origin::default(), &site).await;
        let (opener, task) = refereed_opener(REFEREE);
        session.send(&opener).await;
        session
            .send(&format!(":srv BATCH +h1 chathistory {TASK_ROOM}"))
            .await;
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&in_batch("h1", &ruling)).await;
        let ups = session.ups_within(400).await;
        assert!(!ups.iter().any(act_of(&id)), "held for the batch: {ups:?}");
        session.send(":srv BATCH -h1").await;
        assert_eq!(
            session.ruling_of(&id).await,
            Some(crate::verdict::RulingCheck::Counts)
        );
    }

    /// A task event read inside an open history batch that is no ruling and
    /// waits behind none is held to the batch's close, as the web holds it:
    /// none goes up before; at the close they go up in wire order, before
    /// the batch's rulings. Each line's TAGMSG still goes up at once.
    #[tokio::test]
    async fn task_events_in_a_history_batch_go_up_at_its_close_in_order_before_its_rulings() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let (mut session, _) = session_with_site(Origin::default(), &site).await;
        let (opener, task) = refereed_opener(REFEREE);
        session.send(&opener).await;
        session.ups_within(300).await;
        session
            .send(&format!(":srv BATCH +h1 chathistory {TASK_ROOM}"))
            .await;
        let (ruling, ruling_id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        let (first, first_id) = task_event(90, ALICE, "offer", None, &[]);
        let (second, second_id) = task_event(90, ALICE, "offer", None, &[]);
        for line in [&ruling, &first, &second] {
            session.send(&in_batch("h1", line)).await;
        }
        let mut ups = session.ups_within(400).await;
        for id in [&ruling_id, &first_id, &second_id] {
            assert!(!ups.iter().any(act_of(id)), "held to the close: {ups:?}");
        }
        at(&ups, tagmsg_of(&first_id));
        at(&ups, tagmsg_of(&second_id));
        session.send(":srv BATCH -h1").await;
        ups.extend(session.ups_until_act(&ruling_id, 5).await);
        assert!(
            at(&ups, act_of(&first_id)) < at(&ups, act_of(&second_id))
                && at(&ups, act_of(&second_id)) < at(&ups, act_of(&ruling_id)),
            "in wire order, before the ruling: {ups:?}"
        );
    }

    /// A batch the connection cuts drops the task events it holds, and the
    /// replay on the next connection brings them back; a copy of a held
    /// event read in a later batch goes up once; a live task event goes up
    /// at once while a batch holds an older one.
    #[tokio::test]
    async fn task_events_held_on_a_batch_are_dropped_with_it_and_a_live_one_is_not_held() {
        let site = serve_site(vec![], 0).await;
        let (mut session, _) = session_with_site(Origin::default(), &site).await;
        let (held, held_id) = task_event(90, ALICE, "offer", None, &[]);
        let (live, live_id) = task_event(90, ALICE, "offer", None, &[]);
        session
            .send(&format!(":srv BATCH +h1 chathistory {TASK_ROOM}"))
            .await;
        session.send(&in_batch("h1", &held)).await;
        session.send(&live).await;
        let mut ups = session.ups_within(300).await;
        at(&ups, act_of(&live_id));
        assert!(!ups.iter().any(act_of(&held_id)), "held: {ups:?}");
        // The connection ends with the batch still open.
        let Session {
            server,
            mut events,
            _handle,
        } = session;
        drop(server);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while let Some(event) = events.recv().await {
                ups.extend(up_of(event));
            }
        })
        .await;
        assert!(!ups.iter().any(act_of(&held_id)), "dropped: {ups:?}");

        // Reconnected: the replay brings it back; a copy of it in a later
        // batch goes up once.
        let (mut session, _) = session_with_site(Origin::default(), &site).await;
        for batch in ["h2", "h3"] {
            session
                .send(&format!(":srv BATCH +{batch} chathistory {TASK_ROOM}"))
                .await;
            session.send(&in_batch(batch, &held)).await;
        }
        session.send(":srv BATCH -h2").await;
        session.send(":srv BATCH -h3").await;
        let ups = session.ups_within(500).await;
        assert_eq!(
            ups.iter().filter(|up| act_of(&held_id)(up)).count(),
            1,
            "{ups:?}"
        );
    }

    #[tokio::test]
    async fn a_disconnect_drops_a_ruling_still_being_checked_and_the_replay_brings_it_back() {
        let site = serve_site(vec![(public(91), None)], 1_500).await;
        let (mut session, _) = session_with_site(Origin::default(), &site).await;
        let (opener, task) = refereed_opener(REFEREE);
        let (live, live_id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        let (behind, behind_id) = task_event(90, ALICE, "claim", Some(&task), &[]);
        let (replayed, replayed_id) = task_event(91, REFEREE, "confirm", Some(&task), &[]);
        session.send(&opener).await;
        session.send(&live).await;
        session.send(&behind).await;
        session
            .send(&format!(":srv BATCH +h1 chathistory {TASK_ROOM}"))
            .await;
        session.send(&in_batch("h1", &replayed)).await;
        let mut ups = session.ups_within(200).await;
        // The connection ends with the batch still open.
        let Session {
            server,
            mut events,
            _handle,
        } = session;
        drop(server);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while let Some(event) = events.recv().await {
                ups.extend(up_of(event));
            }
        })
        .await;
        assert!(
            !ups.iter().any(act_of(&live_id)),
            "the ruling still being checked is dropped, not shown: {ups:?}"
        );
        assert!(
            !ups.iter().any(act_of(&behind_id)),
            "and the move behind it"
        );
        assert!(
            !ups.iter().any(act_of(&replayed_id)),
            "the cut batch's is dropped"
        );
        // Neither ruling's line verdict is held back for good.
        at(&ups, verdict_of(&live_id));
        at(&ups, verdict_of(&replayed_id));

        // Reconnected: the replay brings them back, checked and in order.
        let (mut session, _) = session_with_site(Origin::default(), &site).await;
        for line in [&opener, &live, &behind] {
            session.send(line).await;
        }
        let ups = session.ups_until_act(&behind_id, 5).await;
        assert!(matches!(
            ups[at(&ups, act_of(&live_id))],
            Up::Act {
                ruling: Some(crate::verdict::RulingCheck::Counts),
                ..
            }
        ));
        assert!(at(&ups, act_of(&live_id)) < at(&ups, act_of(&behind_id)));
    }

    /// A disconnect that cuts a history batch drops the ruling in it and the
    /// move behind that ruling too, so the replay after reconnecting gives
    /// them back in order: the ruling, then the move.
    #[tokio::test]
    async fn a_move_behind_a_ruling_dropped_with_its_cut_batch_is_dropped_and_replayed_after_it() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let (opener, task) = refereed_opener(REFEREE);
        let (ruling, ruling_id) = task_event(91, REFEREE, "confirm", Some(&task), &[]);
        let (progress, progress_id) = task_event(90, ALICE, "progress", Some(&task), &[]);
        let (mut session, origin) = session_with_site(Origin::default(), &site).await;
        session.send(&opener).await;
        session
            .send(&format!(":srv BATCH +h1 chathistory {TASK_ROOM}"))
            .await;
        session.send(&in_batch("h1", &ruling)).await;
        session.send(&in_batch("h1", &progress)).await;
        let mut ups = session.ups_within(200).await;
        // The connection ends with the batch still open.
        let Session {
            server,
            mut events,
            _handle,
        } = session;
        drop(server);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while let Some(event) = events.recv().await {
                ups.extend(up_of(event));
            }
        })
        .await;
        assert!(
            !ups.iter().any(act_of(&ruling_id)),
            "the ruling is dropped: {ups:?}"
        );
        assert!(
            !ups.iter().any(act_of(&progress_id)),
            "and the move behind it: {ups:?}"
        );

        // Reconnected: the replay brings all three again.
        drop(origin);
        let (mut session, _) = session_with_site(Origin::default(), &site).await;
        session
            .send(&format!(":srv BATCH +h2 chathistory {TASK_ROOM}"))
            .await;
        for line in [&opener, &ruling, &progress] {
            session.send(&in_batch("h2", line)).await;
        }
        session.send(":srv BATCH -h2").await;
        let ups = session.ups_until_act(&progress_id, 5).await;
        assert!(
            at(&ups, act_of(&ruling_id)) < at(&ups, act_of(&progress_id)),
            "the ruling, then the move: {ups:?}"
        );
    }

    /// A task opened in a DM: the referee signs its rulings for the task's
    /// own venue, the DM pair, and sends them to `*`. Each is checked under
    /// that venue, verdict and judgment alike, when this session is one of
    /// the pair: whether the opener was seen or its history was read.
    #[tokio::test]
    async fn a_ruling_on_a_dm_task_is_checked_under_the_tasks_own_venue() {
        use crate::verdict::RulingCheck;
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        origin.hold(REFEREE, public(91), None);
        let ours = crate::chatsig::dm_venue(ALICE, OWN_DID);
        // Seen: ALICE opens the task in a DM to this session.
        let (mut session, origin) = session_with_site(origin, &site).await;
        let (opener, task) = task_event_for(
            90,
            ALICE,
            "offer",
            None,
            &[("+freeq.at/act-home", REFEREE)],
            &ours,
            OWN_NICK,
        );
        session.send(&opener).await;
        for verb in ["expire", "confirm"] {
            let (ruling, id) = task_event_for(91, REFEREE, verb, Some(&task), &[], &ours, "*");
            session.send(&ruling).await;
            assert_eq!(
                session.ups_until_act(&id, 5).await.pop(),
                Some(Up::Act {
                    id,
                    verdict: Some(VerdictState::Device),
                    ruling: Some(RulingCheck::Counts),
                }),
                "{verb}"
            );
        }
        // Read from the history: its opener's venue is the pair it names.
        *origin.actions.lock() = HashMap::new();
        for (pair, expected) in [
            (ours.clone(), Some(Some(RulingCheck::Counts))),
            // Failing: never goes up.
            (crate::chatsig::dm_venue(ALICE, "did:plc:bob"), None),
        ] {
            let task = crate::chatsig::new_event_id();
            origin
                .actions
                .lock()
                .insert(task.clone(), history_in(REFEREE, &task, &pair));
            let (ruling, id) = task_event_for(91, REFEREE, "expire", Some(&task), &[], &pair, "*");
            session.send(&ruling).await;
            assert_eq!(
                session.went_up_as(&id, &task).await,
                expected,
                "a pair {} this session",
                if pair == ours { "with" } else { "without" }
            );
        }
    }

    /// A DM ruling that arrives before this session's own DID is known has
    /// no venue to check its signature under: the app cannot know its
    /// referee, and it is hidden.
    #[tokio::test]
    async fn a_dm_ruling_before_the_session_did_is_known_cannot_be_checked() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        origin.hold(REFEREE, public(91), None);
        let task = crate::chatsig::new_event_id();
        let pair = crate::chatsig::dm_venue(ALICE, OWN_DID);
        origin
            .actions
            .lock()
            .insert(task.clone(), history_in(REFEREE, &task, &pair));
        let origin = Arc::new(origin);
        let base = serve_origin(origin.clone()).await;
        let reader = crate::identity_records::RecordReader::new(
            crate::did::DidResolver::static_map(HashMap::new()),
            freeq_oauth::SharedClient(reqwest::Client::new()),
        );
        let site_base = site.base.clone();
        let lookup = crate::key_lookup::KeyLookup::new(
            reader,
            Some(base),
            std::time::Duration::from_secs(3600),
        )
        .with_retry_delays(Vec::new())
        .with_own_host_base(move |_| site_base.clone());
        // Signed in with no DID the session learns.
        let mut session = Session::open_welcomed(Some(Arc::new(lookup)), "", "127.0.0.1").await;
        let (ruling, id) = task_event_for(91, REFEREE, "expire", Some(&task), &[], &pair, "*");
        session.send(&ruling).await;
        let ups = session.ups_within(1_000).await;
        assert!(
            !ups.iter()
                .any(|up| matches!(up, Up::Act { id: got, .. } if got == &id)),
            "hidden: {ups:?}"
        );
    }

    /// A ruling on a DM task whose opener is not on the connection and whose
    /// history cannot be read: the pair it was signed for is unknown, so its
    /// signature cannot be checked and its referee cannot be known. It is
    /// hidden, and its line's verdict is unverifiable, with no key looked
    /// up.
    #[tokio::test]
    async fn a_dm_ruling_whose_pair_is_unknown_cannot_be_checked() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        origin.hold(REFEREE, public(91), None);
        *origin.action_status.lock() = Some(500);
        let (mut session, origin) = session_with_site(origin, &site).await;
        let task = crate::chatsig::new_event_id();
        let pair = crate::chatsig::dm_venue(ALICE, OWN_DID);
        let (ruling, id) = task_event_for(91, REFEREE, "expire", Some(&task), &[], &pair, "*");
        session.send(&ruling).await;
        let ups = session.ups_within(1_000).await;
        assert!(
            !ups.iter()
                .any(|up| matches!(up, Up::Act { id: got, .. } if got == &id)),
            "hidden: {ups:?}"
        );
        assert!(
            ups.contains(&Up::Verdict {
                id,
                verdict: VerdictState::Unverifiable
            }),
            "its line's verdict follows: {ups:?}"
        );
        assert_eq!(
            origin.key_reads.load(Ordering::SeqCst),
            0,
            "no key looked up"
        );
        assert_eq!(
            site.reads.load(Ordering::SeqCst),
            0,
            "nor the referee's list"
        );
    }

    /// A copy of a ruling's id signed with a key its referee does not list
    /// never goes up; it does not make the genuine ruling under that id a
    /// repeat.
    #[tokio::test]
    async fn a_failing_copy_does_not_hide_the_genuine_ruling_with_its_id() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let (mut session, _) = session_with_site(Origin::default(), &site).await;
        let (opener, task) = refereed_opener(REFEREE);
        session.send(&opener).await;
        let id = crate::chatsig::new_event_id();
        let venue = crate::chatsig::channel_venue(TASK_ROOM);
        let (copy, _) = task_event_as(
            93,
            REFEREE,
            "expire",
            Some(&task),
            &[],
            &venue,
            TASK_ROOM,
            &id,
        );
        session.send(&copy).await;
        assert_eq!(
            session.went_up_as(&id, &task).await,
            None,
            "the copy never goes up"
        );
        let (genuine, _) = task_event_as(
            91,
            REFEREE,
            "expire",
            Some(&task),
            &[],
            &venue,
            TASK_ROOM,
            &id,
        );
        session.send(&genuine).await;
        assert_eq!(
            session.ruling_of(&id).await,
            Some(crate::verdict::RulingCheck::Counts),
            "the genuine ruling"
        );
    }

    /// The genuine ruling under an id still goes up when it arrives while a
    /// failing copy with that id is still being checked: an id is taken as
    /// seen when its event goes up, not when its line arrives. The same
    /// ruling twice still goes up once.
    #[tokio::test]
    async fn a_ruling_arriving_while_a_failing_copy_is_checked_still_goes_up() {
        let site = serve_site(vec![(public(91), None)], 300).await;
        let venue = crate::chatsig::channel_venue(TASK_ROOM);
        let (mut session, _) = session_with_site(Origin::default(), &site).await;
        let (opener, task) = refereed_opener(REFEREE);
        session.send(&opener).await;
        let id = crate::chatsig::new_event_id();
        let ruling = |seed| {
            task_event_as(
                seed,
                REFEREE,
                "expire",
                Some(&task),
                &[],
                &venue,
                TASK_ROOM,
                &id,
            )
            .0
        };
        session.send(&ruling(93)).await;
        session.send(&ruling(91)).await;
        let ups = session.ups_within(3_000).await;
        let rulings: Vec<_> = ups
            .iter()
            .filter_map(|u| match u {
                Up::Act { id: i, ruling, .. } if *i == id => Some(*ruling),
                _ => None,
            })
            .collect();
        assert_eq!(
            rulings,
            vec![Some(crate::verdict::RulingCheck::Counts)],
            "the genuine ruling; the copy never goes up"
        );

        let (opener, task) = refereed_opener(REFEREE);
        session.send(&opener).await;
        let id = crate::chatsig::new_event_id();
        let (twice, _) = task_event_as(
            91,
            REFEREE,
            "expire",
            Some(&task),
            &[],
            &venue,
            TASK_ROOM,
            &id,
        );
        session.send(&twice).await;
        session.send(&twice).await;
        let ups = session.ups_within(2_000).await;
        let acts = ups
            .iter()
            .filter(|u| matches!(u, Up::Act { id: i, .. } if *i == id))
            .count();
        assert_eq!(acts, 1, "the same ruling twice goes up once: {ups:?}");
    }

    /// An opener names its task's referee only once its signature checks: an
    /// unsigned line under the opener's id naming another referee, before or
    /// after the real opener, does not change how the genuine ruling is
    /// judged. Until a signed opener checks, the referee is read from the
    /// task's history.
    #[tokio::test]
    async fn only_an_opener_whose_signature_checks_names_its_referee() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        for fake_first in [false, true] {
            let origin = Origin::default();
            origin.hold(ALICE, public(90), None);
            let (mut session, origin) = session_with_site(origin, &site).await;
            let (opener, task) = refereed_opener(REFEREE);
            origin
                .actions
                .lock()
                .insert(task.clone(), history_of(REFEREE, &task));
            let fake: HashMap<String, String> = [
                ("+freeq.at/act", "handoff"),
                ("+freeq.at/act-verb", "offer"),
                ("+freeq.at/from", ALICE),
                ("+freeq.at/act-home", "did:web:evil.example"),
                (crate::chatsig::EVENT_ID_TAG, task.as_str()),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
            let fake = line(fake, "TAGMSG", TASK_ROOM, None);
            let lines = match fake_first {
                true => [&fake, &opener],
                false => [&opener, &fake],
            };
            for l in lines {
                session.send(l).await;
            }
            session.ups_within(300).await;
            let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
            session.send(&ruling).await;
            assert_eq!(
                session.ruling_of(&id).await,
                Some(crate::verdict::RulingCheck::Counts),
                "fake first: {fake_first}"
            );
        }
    }

    /// A ruling with no signature, or one that cannot be read (an unknown
    /// algorithm, a tag not in `alg:kid:sig` form, no `from`), fails on a
    /// task that names its referee, and never goes up, and cannot be checked
    /// on one that names none, and goes up at once. Neither has a check to
    /// wait for: the move behind it does not wait.
    #[tokio::test]
    async fn an_unsigned_or_unreadable_ruling_fails_where_its_task_names_a_referee() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        // A well-formed signature over a ruling whose `from` is then left off.
        let (signed, _) = task_event(91, REFEREE, "expire", Some("01TASK"), &[]);
        let real_sig = signed
            .split(' ')
            .next()
            .unwrap()
            .trim_start_matches('@')
            .split(';')
            .find_map(|t| t.strip_prefix(&format!("{}=", crate::sigtag::SIG_TAG)))
            .unwrap()
            .to_string();
        let kinds: [(&str, Option<&str>, bool); 4] = [
            ("unsigned", None, true),
            ("unknown algorithm", Some("ed99999:somekid:c2ln"), true),
            ("not alg:kid:sig", Some("garbled"), true),
            ("no from", Some(real_sig.as_str()), false),
        ];
        // Failing where its task names a referee: it never goes up.
        for (named, expected) in [
            (true, None),
            (false, Some(Some(crate::verdict::RulingCheck::CannotCheck))),
        ] {
            for (kind, sig, with_from) in kinds {
                let (mut session, _) = session_with_site(Origin::default(), &site).await;
                let (opener, task) = if named {
                    refereed_opener(REFEREE)
                } else {
                    task_event(90, ALICE, "offer", None, &[])
                };
                session.send(&opener).await;
                session.ups_within(200).await;
                let id = crate::chatsig::new_event_id();
                let mut tags: HashMap<String, String> = [
                    ("+freeq.at/act", "handoff"),
                    ("+freeq.at/act-verb", "expire"),
                    ("+freeq.at/act-id", task.as_str()),
                    (crate::chatsig::EVENT_ID_TAG, id.as_str()),
                ]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
                if with_from {
                    tags.insert("+freeq.at/from".to_string(), REFEREE.to_string());
                }
                if let Some(sig) = sig {
                    tags.insert(crate::sigtag::SIG_TAG.to_string(), sig.to_string());
                }
                let (claim, claim_id) = task_event(90, ALICE, "claim", Some(&task), &[]);
                let sent = std::time::Instant::now();
                session.send(&line(tags, "TAGMSG", TASK_ROOM, None)).await;
                session.send(&claim).await;
                let ups = session.ups_until_act(&claim_id, 3).await;
                assert!(
                    sent.elapsed() < std::time::Duration::from_secs(3),
                    "{kind}, named {named}"
                );
                let went_up = ups.iter().find_map(|up| match up {
                    Up::Act {
                        id: got, ruling, ..
                    } if *got == id => Some(*ruling),
                    _ => None,
                });
                assert_eq!(went_up, expected, "{kind}, named {named}: {ups:?}");
            }
        }
    }

    /// A ruling arrives before its task's opener and reads the task's
    /// history, slowly, and the read fails; the opener arrives and checks
    /// while the read is in flight. The opener's naming replaces the read:
    /// the ruling is judged from it, and a second ruling reads nothing.
    #[tokio::test]
    async fn an_opener_checked_while_a_history_read_is_in_flight_names_its_referee() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin {
            action_delay_ms: 800,
            ..Default::default()
        };
        *origin.action_status.lock() = Some(500);
        let (mut session, origin) = session_with_site(origin, &site).await;
        let (opener, task) = refereed_opener(REFEREE);
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&ruling).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        session.send(&opener).await;
        assert_eq!(
            session.ruling_of(&id).await,
            Some(crate::verdict::RulingCheck::Counts),
            "judged from the opener's naming"
        );
        let (again, again_id) = task_event(91, REFEREE, "confirm", Some(&task), &[]);
        session.send(&again).await;
        assert_eq!(
            session.ruling_of(&again_id).await,
            Some(crate::verdict::RulingCheck::Counts)
        );
        assert_eq!(
            origin.action_reads.load(Ordering::SeqCst),
            1,
            "the second ruling read nothing"
        );
    }

    /// A ruling its check finds failing never goes up, and the move behind
    /// it on its task goes on as soon as the check says so, without waiting
    /// for the ruling's own line verdict, which still follows.
    #[tokio::test]
    async fn a_failing_ruling_never_goes_up_and_the_move_behind_it_does_not_wait_for_its_verdict() {
        // The referee's list answers at once; every signer's key is read
        // slowly, so the ruling's line verdict is slow.
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin {
            delay_ms: 1_500,
            ..Default::default()
        };
        let (mut session, _) = session_with_site(origin, &site).await;
        let (opener, task) = refereed_opener(REFEREE);
        session.send(&opener).await;
        // The opener names its referee once its own check settles.
        let ups = session.ups_within(2_500).await;
        assert!(ups.iter().any(verdict_of(&task)), "{ups:?}");
        let (ruling, id) = task_event(93, REFEREE, "expire", Some(&task), &[]);
        let (claim, claim_id) = task_event(90, ALICE, "claim", Some(&task), &[]);
        let sent = std::time::Instant::now();
        session.send(&ruling).await;
        session.send(&claim).await;
        let mut ups = session.ups_until_act(&claim_id, 5).await;
        assert!(
            sent.elapsed() < std::time::Duration::from_millis(1_000),
            "the move did not wait for the ruling's verdict: {ups:?}"
        );
        ups.extend(session.ups_within(3_000).await);
        assert!(!ups.iter().any(act_of(&id)), "never goes up: {ups:?}");
        assert!(
            ups.iter().any(verdict_of(&id)),
            "its line's verdict still follows: {ups:?}"
        );
    }

    /// One event as `/api/v1/actions/{id}` serves it: `verb` by `signer`
    /// with `seed`'s key on `task` (an opener when `None`), posted to
    /// TASK_ROOM. Returns it and its event id.
    fn served(
        seed: u8,
        signer: &str,
        verb: &str,
        task: Option<&str>,
        extra: &[(&str, &str)],
    ) -> (Value, String) {
        let id = crate::chatsig::new_event_id();
        let venue = crate::chatsig::channel_venue(TASK_ROOM);
        served_as(seed, signer, verb, task, extra, &venue, &id)
    }

    /// [`served`], posted to `venue` under the event id `id`.
    fn served_as(
        seed: u8,
        signer: &str,
        verb: &str,
        task: Option<&str>,
        extra: &[(&str, &str)],
        venue: &str,
        id: &str,
    ) -> (Value, String) {
        let (venue, id) = (venue.to_string(), id.to_string());
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let mut tags = vec![
            ("+freeq.at/act", "handoff"),
            ("+freeq.at/act-verb", verb),
            ("+freeq.at/from", signer),
        ];
        if let Some(task) = task {
            tags.push(("+freeq.at/act-id", task));
        }
        tags.extend_from_slice(extra);
        let canonical = crate::act::act_canonical(tags.clone(), &venue, &id).unwrap();
        let signature = crate::act::sign_act(tags, &venue, &id, &key).unwrap();
        let event = json!({
            "event_id": id,
            "canonical": canonical,
            "signature": signature,
            "actor_did": signer,
            "venue": venue,
            "confirm_state": null,
            "timestamp": 1_700_000_000,
        });
        (event, id)
    }

    /// A task's history as the route answers it, its events in order.
    fn served_history(task: &str, events: Vec<Value>) -> Value {
        json!({
            "act_id": task,
            "venue": crate::chatsig::channel_venue(TASK_ROOM),
            "task": { "state": "open" },
            "events": events,
        })
    }

    fn ids_of(history: &Value) -> Vec<String> {
        history["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["event_id"].as_str().unwrap().to_string())
            .collect()
    }

    /// A task's history read through the SDK leaves out a ruling signed with
    /// a key its referee's own site does not list, and keeps one the site
    /// lists and one on a task naming no referee, with every field the
    /// server sent.
    #[tokio::test]
    async fn the_task_history_leaves_out_a_ruling_that_fails_its_referee_check() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        let (opener, task) = served(90, ALICE, "offer", None, &[("+freeq.at/act-home", REFEREE)]);
        let (claim, claim_id) = served(90, ALICE, "claim", Some(&task), &[]);
        let (failing, _) = served(93, REFEREE, "confirm", Some(&task), &[]);
        let (counting, counting_id) = served(91, REFEREE, "expire", Some(&task), &[]);
        origin.actions.lock().insert(
            task.clone(),
            served_history(&task, vec![opener, claim, failing, counting]),
        );
        let (plain, plain_task) = served(90, ALICE, "offer", None, &[]);
        let (unrefereed, unrefereed_id) = served(93, REFEREE, "expire", Some(&plain_task), &[]);
        origin.actions.lock().insert(
            plain_task.clone(),
            served_history(&plain_task, vec![plain, unrefereed]),
        );
        let (session, _) = session_with_site(origin, &site).await;

        let history = session._handle.task_history(&task).await.unwrap();
        assert_eq!(ids_of(&history), [task.clone(), claim_id, counting_id]);
        assert_eq!(history["act_id"], json!(task));
        assert_eq!(history["task"], json!({ "state": "open" }));
        assert_eq!(history["events"][1]["actor_did"], json!(ALICE));
        assert_eq!(history["events"][1]["timestamp"], json!(1_700_000_000));

        let history = session._handle.task_history(&plain_task).await.unwrap();
        assert_eq!(
            ids_of(&history),
            [plain_task, unrefereed_id],
            "no referee named"
        );
    }

    /// The rulings in one history are judged together: three asks of a
    /// referee whose site does not answer share one read, and the history
    /// comes back within one read's time, every ruling kept.
    #[tokio::test]
    async fn the_rulings_in_one_task_history_are_judged_together() {
        let site = serve_site(vec![(public(91), None)], 800).await;
        *site.status.lock() = Some(503);
        let origin = Origin::default();
        let (opener, task) = served(90, ALICE, "offer", None, &[("+freeq.at/act-home", REFEREE)]);
        let mut events = vec![opener];
        for seed in [91, 93, 95] {
            events.push(served(seed, REFEREE, "expire", Some(&task), &[]).0);
        }
        origin
            .actions
            .lock()
            .insert(task.clone(), served_history(&task, events));
        let (session, _) = session_with_site(origin, &site).await;
        let asked = std::time::Instant::now();
        let history = session._handle.task_history(&task).await.unwrap();
        assert!(
            asked.elapsed() < std::time::Duration::from_millis(1_500),
            "{:?}",
            asked.elapsed()
        );
        assert_eq!(ids_of(&history).len(), 4, "none can be checked: all kept");
        assert_eq!(site.reads.load(Ordering::SeqCst), 1, "one shared read");
    }

    /// A receipt the server filed and marked ignored is left out of a task's
    /// history read through the SDK; one with no mark stays.
    #[tokio::test]
    async fn the_task_history_leaves_out_an_ignored_receipt() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        let (opener, task) = served(90, ALICE, "offer", None, &[("+freeq.at/act-home", REFEREE)]);
        let (claim, claim_id) = served(90, ALICE, "claim", Some(&task), &[]);
        let (mut ignored, _) = served(91, REFEREE, "confirm", Some(&task), &[]);
        ignored["confirm_state"] = json!("ignored");
        let (receipt, receipt_id) = served(91, REFEREE, "confirm", Some(&task), &[]);
        origin.actions.lock().insert(
            task.clone(),
            served_history(&task, vec![opener, claim, ignored, receipt]),
        );
        let (session, _) = session_with_site(origin, &site).await;

        let history = session._handle.task_history(&task).await.unwrap();
        assert_eq!(ids_of(&history), [task, claim_id, receipt_id]);
    }

    /// `event` as a server that took `name` out of its document serves it,
    /// its signature left as it was.
    fn stripped(mut event: Value, name: &str) -> Value {
        let mut doc: serde_json::Map<String, Value> =
            serde_json::from_str(event["canonical"].as_str().unwrap()).unwrap();
        doc.remove(name);
        event["canonical"] = json!(Value::Object(doc).to_string());
        event
    }

    /// A task's opening post read from the server counts only once its own
    /// signature checks: one served with its `act-home` taken out no longer
    /// matches its signature, so every ruling on its task fails, live and in
    /// the task's history, and the live ruling's line still gets its verdict.
    #[tokio::test]
    async fn a_fetched_opener_whose_signature_no_longer_matches_fails_its_rulings() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        origin.hold(REFEREE, public(91), None);
        let (opener, task) = served(90, ALICE, "offer", None, &[("+freeq.at/act-home", REFEREE)]);
        let (claim, claim_id) = served(90, ALICE, "claim", Some(&task), &[]);
        let (counting, _) = served(91, REFEREE, "expire", Some(&task), &[]);
        origin.actions.lock().insert(
            task.clone(),
            served_history(&task, vec![stripped(opener, "act-home"), claim, counting]),
        );
        let (mut session, _) = session_with_site(origin, &site).await;
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        let (move_after, move_id) = task_event(90, ALICE, "claim", Some(&task), &[]);
        session.send(&ruling).await;
        session.send(&move_after).await;
        let mut ups = session.ups_until_act(&move_id, 5).await;
        ups.extend(session.ups_within(300).await);
        assert!(
            !ups.iter()
                .any(|up| matches!(up, Up::Act { id: got, .. } if got == &id)),
            "never goes up: {ups:?}"
        );
        assert!(
            ups.contains(&Up::Verdict {
                id,
                verdict: VerdictState::Device
            }),
            "its line's verdict, under the channel's venue: {ups:?}"
        );
        let history = session._handle.task_history(&task).await.unwrap();
        assert_eq!(ids_of(&history), [task, claim_id]);
    }

    /// In a direct conversation, a ruling on a task whose fetched opener was
    /// altered fails at once, before the pair it was signed for is worked
    /// out, which needs that opener; its line's verdict is unverifiable.
    #[tokio::test]
    async fn a_dm_ruling_on_a_task_whose_fetched_opener_was_altered_fails() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        let pair = crate::chatsig::dm_venue(ALICE, OWN_DID);
        let task = crate::chatsig::new_event_id();
        let (opener, _) = served_as(
            90,
            ALICE,
            "offer",
            None,
            &[("+freeq.at/act-home", REFEREE)],
            &pair,
            &task,
        );
        origin.actions.lock().insert(
            task.clone(),
            json!({ "act_id": task, "events": [stripped(opener, "act-home")] }),
        );
        let (mut session, _) = session_with_site(origin, &site).await;
        let (ruling, id) = task_event_for(91, REFEREE, "expire", Some(&task), &[], &pair, "*");
        let (move_after, move_id) =
            task_event_for(90, ALICE, "claim", Some(&task), &[], &pair, OWN_NICK);
        session.send(&ruling).await;
        session.send(&move_after).await;
        let mut ups = session.ups_until_act(&move_id, 5).await;
        ups.extend(session.ups_within(300).await);
        assert!(
            !ups.iter()
                .any(|up| matches!(up, Up::Act { id: got, .. } if got == &id)),
            "never goes up: {ups:?}"
        );
        assert!(
            ups.contains(&Up::Verdict {
                id,
                verdict: VerdictState::Unverifiable
            }),
            "{ups:?}"
        );
    }

    /// A fetched opener whose poster's key is found nowhere cannot name the
    /// referee: its rulings are hidden, and it is kept with its signed
    /// document. While the key lookup remembers the miss, the next ruling
    /// reads no history and asks for no key.
    #[tokio::test]
    async fn a_fetched_opener_whose_key_is_found_nowhere_is_kept_while_the_miss_stands() {
        const CAROL: &str = "did:plc:carol";
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        // The server lists CAROL's account and finds no record: a settled
        // miss.
        origin.repos.lock().insert(
            CAROL.to_string(),
            Arc::new(parking_lot::Mutex::new(crate::test_support::StubRepo::new(
                CAROL,
            ))),
        );
        let (opener, task) = served(92, CAROL, "offer", None, &[("+freeq.at/act-home", REFEREE)]);
        origin
            .actions
            .lock()
            .insert(task.clone(), served_history(&task, vec![opener]));
        let (mut session, origin) = session_with_site(origin, &site).await;
        let mut asked = None;
        for _ in 0..2 {
            let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
            session.send(&ruling).await;
            assert_eq!(session.went_up_as(&id, &task).await, None, "hidden");
            assert_eq!(origin.action_reads.load(Ordering::SeqCst), 1);
            let now = origin.asked_for(CAROL);
            assert_eq!(*asked.get_or_insert(now), now, "no key asked again");
        }
    }

    /// When a source failed at the fetched opener's check, the lookup
    /// remembers no miss, and the next ruling checks the kept document again
    /// at once: one key request, no history read.
    #[tokio::test]
    async fn a_fetched_opener_whose_key_lookup_failed_is_checked_again_at_the_next_ruling() {
        const CAROL: &str = "did:plc:carol";
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        // CAROL's records cannot be read: the server has no copy and her
        // DID does not resolve.
        let (opener, task) = served(92, CAROL, "offer", None, &[("+freeq.at/act-home", REFEREE)]);
        origin
            .actions
            .lock()
            .insert(task.clone(), served_history(&task, vec![opener]));
        let (mut session, origin) = session_with_site(origin, &site).await;
        let mut asked = Vec::new();
        for _ in 0..2 {
            let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
            session.send(&ruling).await;
            assert_eq!(session.went_up_as(&id, &task).await, None, "hidden");
            assert_eq!(origin.action_reads.load(Ordering::SeqCst), 1);
            asked.push(origin.asked_for(CAROL));
        }
        assert_eq!(asked[1] - asked[0], 1, "one key request");
    }

    /// A fetched opener that checks and names no referee leaves its task's
    /// rulings as they were before step 9: shown, not checked.
    #[tokio::test]
    async fn a_fetched_opener_naming_no_referee_leaves_its_rulings_unchecked() {
        use crate::verdict::RulingCheck;
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        let (opener, task) = served(90, ALICE, "offer", None, &[]);
        origin
            .actions
            .lock()
            .insert(task.clone(), served_history(&task, vec![opener]));
        let (mut session, _) = session_with_site(origin, &site).await;
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&ruling).await;
        assert_eq!(session.ruling_of(&id).await, Some(RulingCheck::CannotCheck));
    }

    /// A live opener whose signature checks replaces what a fetched copy
    /// gave, a copy found altered included.
    #[tokio::test]
    async fn a_live_opener_that_checks_replaces_a_fetched_copy_found_altered() {
        use crate::verdict::RulingCheck;
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        let venue = crate::chatsig::channel_venue(TASK_ROOM);
        let task = crate::chatsig::new_event_id();
        let home = [("+freeq.at/act-home", REFEREE)];
        let (opener, _) = served_as(90, ALICE, "offer", None, &home, &venue, &task);
        origin.actions.lock().insert(
            task.clone(),
            served_history(&task, vec![stripped(opener, "act-home")]),
        );
        let (mut session, _) = session_with_site(origin, &site).await;
        let (first, first_id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&first).await;
        assert_eq!(session.went_up_as(&first_id, &task).await, None, "fails");
        let (live, _) = task_event_as(90, ALICE, "offer", None, &home, &venue, TASK_ROOM, &task);
        session.send(&live).await;
        session.ups_within(300).await;
        let (second, second_id) = task_event(91, REFEREE, "confirm", Some(&task), &[]);
        session.send(&second).await;
        assert_eq!(
            session.ruling_of(&second_id).await,
            Some(RulingCheck::Counts)
        );
    }

    /// Tasks are not chat: an opening post signed with a key only the
    /// connected server lists under its poster's DID names no referee, live
    /// or read from the history, and its task's rulings are hidden.
    #[tokio::test]
    async fn an_opener_under_a_key_only_the_server_vouches_for_names_no_referee() {
        const CAROL: &str = "did:plc:carol";
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        origin.hold(CAROL, public(92), None);
        let home = [("+freeq.at/act-home", REFEREE)];
        let (fetched, fetched_task) = served(92, CAROL, "offer", None, &home);
        let (on_fetched, _) = served(91, REFEREE, "expire", Some(&fetched_task), &[]);
        origin.actions.lock().insert(
            fetched_task.clone(),
            served_history(&fetched_task, vec![fetched, on_fetched]),
        );
        let (mut session, _) = session_with_site(origin, &site).await;
        let (live, task) = task_event(92, CAROL, "offer", None, &home);
        session.send(&live).await;
        session.ups_within(300).await;
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&ruling).await;
        assert_eq!(session.went_up_as(&id, &task).await, None, "live: hidden");
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&fetched_task), &[]);
        session.send(&ruling).await;
        assert_eq!(
            session.went_up_as(&id, &fetched_task).await,
            None,
            "fetched: hidden"
        );
        let history = session._handle.task_history(&fetched_task).await.unwrap();
        assert_eq!(ids_of(&history), [fetched_task]);
    }

    /// A session whose connected server vouches for SIGNER's key 26 and
    /// serves SIGNER's records from the repository SIGNER's PDS lists, its
    /// key lookup's ttl an hour, so that a listing goes past it only where
    /// the test says so (`KeyLookup::backdate_listing`); SIGNER's key is
    /// met through the server on a chat line first, before it is published.
    /// With the origin, the repository, the PDS's listing count and the
    /// lookup.
    async fn vouched_poster() -> (
        Session,
        Arc<Origin>,
        SharedRepo,
        Arc<AtomicUsize>,
        Arc<crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>>,
    ) {
        vouched_poster_ttl(3600).await
    }

    /// [`vouched_poster`], its key lookup's ttl `ttl_secs` seconds.
    async fn vouched_poster_ttl(
        ttl_secs: u64,
    ) -> (
        Session,
        Arc<Origin>,
        SharedRepo,
        Arc<AtomicUsize>,
        Arc<crate::key_lookup::KeyLookup<freeq_oauth::SharedClient>>,
    ) {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let (document, repo, pds_listings) = signer_repo(&[]).await;
        let origin = Arc::new(Origin::default());
        origin.hold(SIGNER, public(26), None);
        origin.repos.lock().insert(SIGNER.to_string(), repo.clone());
        let base = serve_origin(origin.clone()).await;
        let reader = crate::identity_records::RecordReader::new(
            crate::did::DidResolver::static_map(HashMap::from([(SIGNER.to_string(), document)])),
            freeq_oauth::SharedClient(reqwest::Client::new()),
        );
        let site_base = site.base.clone();
        let lookup = Arc::new(
            crate::key_lookup::KeyLookup::new(
                reader,
                Some(base),
                std::time::Duration::from_secs(ttl_secs),
            )
            .with_retry_delays(Vec::new())
            .with_own_host_base(move |_| site_base.clone()),
        );
        let mut session = Session::open_welcomed(Some(lookup.clone()), OWN_DID, "127.0.0.1").await;
        let (chat, _) = signed_message(26, "before publishing");
        session.send(&chat).await;
        assert_eq!(
            session.next_line().await.settled.map(|v| v.layer),
            Some(Some(KeyLayer::Vouched))
        );
        (session, origin, repo, pds_listings, lookup)
    }

    /// Past a one-second ttl, for the tests whose next step waits on a kept
    /// opening post's own age (`recheck_due`) and not only on the lookup's
    /// held listing, which
    /// [`crate::key_lookup::KeyLookup::backdate_listing`] dates back.
    async fn past_the_ttl() {
        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    }

    /// SIGNER's opener of a task naming REFEREE, with key 26.
    fn signers_opener() -> (String, String) {
        task_event(
            26,
            SIGNER,
            "offer",
            None,
            &[("+freeq.at/act-home", REFEREE)],
        )
    }

    /// An opening post whose key the app holds only as the server vouched
    /// for it lists its poster's records once, through the connected
    /// server's records route and not at the PDS, and, finding the key
    /// published since, names the referee; the key is then held as found
    /// in the records, not as the server's.
    #[tokio::test]
    async fn an_opener_under_a_vouched_key_lists_its_posters_records_through_the_server_once() {
        use crate::verdict::RulingCheck;
        let (mut session, origin, repo, pds_listings, lookup) = vouched_poster().await;
        repo.lock()
            .add(crate::identity_records::DEVICE_KEY_TYPE, &device_record(26));
        lookup.backdate_listing(SIGNER);
        let listed = origin.record_reads.load(Ordering::SeqCst);
        let at_pds = pds_listings.load(Ordering::SeqCst);
        let (opener, task) = signers_opener();
        session.send(&opener).await;
        session.ups_within(500).await;
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&ruling).await;
        assert_eq!(session.ruling_of(&id).await, Some(RulingCheck::Counts));
        assert_eq!(
            origin.record_reads.load(Ordering::SeqCst) - listed,
            1,
            "its records listed once, through the server"
        );
        assert_eq!(
            pds_listings.load(Ordering::SeqCst),
            at_pds,
            "the PDS is not asked"
        );
        let kid = crate::sigtag::derive_kid_bytes(&public(26));
        assert!(!lookup.holds_origin_answer(SIGNER, &kid).await);
    }

    /// The same with the key still unpublished: the listing finds nothing,
    /// the server's key stays held, so the poster's next chat line asks for
    /// no key, and the ruling is hidden.
    #[tokio::test]
    async fn an_opener_under_a_key_still_unpublished_keeps_the_servers_key() {
        let (mut session, origin, _repo, pds_listings, lookup) = vouched_poster().await;
        lookup.backdate_listing(SIGNER);
        let listed = origin.record_reads.load(Ordering::SeqCst);
        let at_pds = pds_listings.load(Ordering::SeqCst);
        let (opener, task) = signers_opener();
        session.send(&opener).await;
        session.ups_within(500).await;
        let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&ruling).await;
        assert_eq!(session.went_up_as(&id, &task).await, None, "hidden");
        assert_eq!(origin.record_reads.load(Ordering::SeqCst) - listed, 1);
        assert_eq!(pds_listings.load(Ordering::SeqCst), at_pds);
        session.ups_within(300).await;
        let asked = origin.asked_for(SIGNER);
        let (chat, _) = signed_message(26, "still unpublished");
        session.send(&chat).await;
        assert_eq!(
            session.next_line().await.settled.map(|v| v.layer),
            Some(Some(KeyLayer::Vouched))
        );
        assert_eq!(origin.asked_for(SIGNER), asked, "no key request");
    }

    /// A fetched opening post under a key only the server vouches for is
    /// kept as untrusted with its signed document: a second ruling inside
    /// the lookup's ttl reads no history and lists nothing; one after the
    /// ttl lists the poster once and reads no history; and once the key is
    /// published, the next ruling after the ttl lists the poster, the kept
    /// document checks, and the ruling shows.
    #[tokio::test]
    async fn a_fetched_opener_under_a_vouched_key_is_kept_and_checked_again_after_the_ttl() {
        use crate::verdict::RulingCheck;
        let (mut session, origin, repo, _pds_listings, _lookup) = vouched_poster_ttl(1).await;
        let (opener, task) = served(
            26,
            SIGNER,
            "offer",
            None,
            &[("+freeq.at/act-home", REFEREE)],
        );
        origin
            .actions
            .lock()
            .insert(task.clone(), served_history(&task, vec![opener]));
        past_the_ttl().await;
        let listed = origin.record_reads.load(Ordering::SeqCst);
        let (first, first_id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&first).await;
        assert_eq!(session.went_up_as(&first_id, &task).await, None, "hidden");
        assert_eq!(origin.action_reads.load(Ordering::SeqCst), 1);
        assert_eq!(origin.record_reads.load(Ordering::SeqCst) - listed, 1);
        let (second, second_id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&second).await;
        assert_eq!(session.went_up_as(&second_id, &task).await, None);
        assert_eq!(
            origin.action_reads.load(Ordering::SeqCst),
            1,
            "inside the ttl: no history read"
        );
        assert_eq!(
            origin.record_reads.load(Ordering::SeqCst) - listed,
            1,
            "inside the ttl: no listing"
        );
        past_the_ttl().await;
        let (third, third_id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&third).await;
        assert_eq!(session.went_up_as(&third_id, &task).await, None);
        assert_eq!(
            origin.action_reads.load(Ordering::SeqCst),
            1,
            "after the ttl: no history read"
        );
        assert_eq!(
            origin.record_reads.load(Ordering::SeqCst) - listed,
            2,
            "after the ttl: one listing"
        );
        repo.lock()
            .add(crate::identity_records::DEVICE_KEY_TYPE, &device_record(26));
        past_the_ttl().await;
        let (fourth, fourth_id) = task_event(91, REFEREE, "confirm", Some(&task), &[]);
        session.send(&fourth).await;
        assert_eq!(
            session.ruling_of(&fourth_id).await,
            Some(RulingCheck::Counts)
        );
        assert_eq!(origin.action_reads.load(Ordering::SeqCst), 1);
        assert_eq!(origin.record_reads.load(Ordering::SeqCst) - listed, 3);
    }

    /// A kept untrusted opening post is checked again once the lookup's ttl
    /// has passed since its `since` on the wall clock, the clock the lookup's
    /// own ttl runs on; not before.
    #[tokio::test]
    async fn a_kept_opener_checked_more_than_the_ttl_ago_on_the_wall_clock_is_checked_again() {
        let (document, repo, _pds_listings) = signer_repo(&[]).await;
        let origin = Arc::new(Origin::default());
        origin.hold(SIGNER, public(26), None);
        origin.repos.lock().insert(SIGNER.to_string(), repo);
        let base = serve_origin(origin.clone()).await;
        let lookup = Arc::new(
            crate::key_lookup::KeyLookup::new(
                crate::identity_records::RecordReader::new(
                    crate::did::DidResolver::static_map(HashMap::from([(
                        SIGNER.to_string(),
                        document,
                    )])),
                    freeq_oauth::SharedClient(reqwest::Client::new()),
                ),
                Some(base),
                std::time::Duration::from_secs(3600),
            )
            .with_retry_delays(Vec::new()),
        );
        let acts = ActLine::new(
            mpsc::channel(16).0,
            Some(Arc::new(SignatureChecker::new(lookup))),
            Arc::new(parking_lot::Mutex::new(DidMapsState::default())),
            Default::default(),
        );
        let (opener, task) = served(
            26,
            SIGNER,
            "offer",
            None,
            &[("+freeq.at/act-home", REFEREE)],
        );
        let signed = history_act(&opener).and_then(|act| act.signed);
        let kept = |since| TaskOpener {
            fetched: true,
            untrusted: true,
            since: Some(since),
            signed: signed.clone(),
            ..TaskOpener::default()
        };
        // Checked a minute ago: not checked again.
        let recent = chrono::Utc::now() - chrono::TimeDelta::minutes(1);
        let _ = acts.homes.lock().cell(&task).set(Ok(kept(recent)));
        let held = acts.home_of(&task).await.unwrap();
        assert_eq!(held.since, Some(recent));
        assert_eq!(origin.asked_for(SIGNER), 0);
        // Checked two hours ago: checked again, from its bytes.
        let old = chrono::Utc::now() - chrono::TimeDelta::hours(2);
        acts.homes.lock().cells.remove(&task);
        let _ = acts.homes.lock().cell(&task).set(Ok(kept(old)));
        let again = acts.home_of(&task).await.unwrap();
        assert!(again.untrusted, "still only the server's key");
        assert!(again.since.is_some_and(|since| since > old), "{again:?}");
        assert_eq!(origin.asked_for(SIGNER), 1, "its key looked up");
    }

    /// A fetched opening post found altered is kept with its signed
    /// document: no ruling on its task reads the history again, inside the
    /// lookup's ttl or after it, and each fails.
    #[tokio::test]
    async fn a_fetched_opener_found_altered_is_kept_and_its_history_read_once() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        let (opener, task) = served(90, ALICE, "offer", None, &[("+freeq.at/act-home", REFEREE)]);
        origin.actions.lock().insert(
            task.clone(),
            served_history(&task, vec![stripped(opener, "act-home")]),
        );
        let (mut session, origin) = session_with_site_ttl(origin, &site, 1).await;
        for wait in [false, false, true] {
            if wait {
                past_the_ttl().await;
            }
            let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
            session.send(&ruling).await;
            assert_eq!(session.went_up_as(&id, &task).await, None, "fails");
            assert_eq!(origin.action_reads.load(Ordering::SeqCst), 1);
        }
    }

    /// A history the server answers without the task's opening post is
    /// remembered for the connection: the next ruling reads nothing.
    #[tokio::test]
    async fn a_history_without_its_opener_is_read_once() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        let task = crate::chatsig::new_event_id();
        let (claim, _) = served(90, ALICE, "claim", Some(&task), &[]);
        origin
            .actions
            .lock()
            .insert(task.clone(), served_history(&task, vec![claim]));
        let (mut session, origin) = session_with_site(origin, &site).await;
        for _ in 0..2 {
            let (ruling, id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
            session.send(&ruling).await;
            assert_eq!(session.went_up_as(&id, &task).await, None, "hidden");
            assert_eq!(origin.action_reads.load(Ordering::SeqCst), 1);
        }
    }

    /// A task's history read through the SDK leaves out a ruling whose
    /// task's referee the app cannot know: the history holds no opener, or
    /// one under a key nobody can find. A ruling on a task naming no
    /// referee stays.
    #[tokio::test]
    async fn the_task_history_leaves_out_a_ruling_whose_referee_cannot_be_known() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin::default();
        let task = crate::chatsig::new_event_id();
        let (claim, claim_id) = served(90, ALICE, "claim", Some(&task), &[]);
        let (ruling, _) = served(91, REFEREE, "expire", Some(&task), &[]);
        origin
            .actions
            .lock()
            .insert(task.clone(), served_history(&task, vec![claim, ruling]));
        let (unknown, unknown_task) = served(
            92,
            "did:plc:carol",
            "offer",
            None,
            &[("+freeq.at/act-home", REFEREE)],
        );
        let (on_unknown, _) = served(91, REFEREE, "expire", Some(&unknown_task), &[]);
        origin.actions.lock().insert(
            unknown_task.clone(),
            served_history(&unknown_task, vec![unknown, on_unknown]),
        );
        let (session, _) = session_with_site(origin, &site).await;
        let history = session._handle.task_history(&task).await.unwrap();
        assert_eq!(ids_of(&history), [claim_id], "no opener");
        let history = session._handle.task_history(&unknown_task).await.unwrap();
        assert_eq!(ids_of(&history), [unknown_task], "its key not found");
    }

    /// A task's history read that does not answer fails after its limit,
    /// as the other Rust reads do.
    #[tokio::test]
    async fn a_task_history_whose_server_does_not_answer_fails_after_its_limit() {
        let site = serve_site(vec![], 0).await;
        let origin = Origin {
            action_delay_ms: 60_000,
            ..Default::default()
        };
        let (opener, task) = served(90, ALICE, "offer", None, &[]);
        origin
            .actions
            .lock()
            .insert(task.clone(), served_history(&task, vec![opener]));
        let (session, _) = session_with_site(origin, &site).await;
        let asked = std::time::Instant::now();
        let read = tokio::time::timeout(
            TASK_HISTORY_READ_WAIT + std::time::Duration::from_secs(3),
            session._handle.task_history(&task),
        )
        .await;
        assert!(matches!(read, Ok(Err(_))), "{read:?}");
        assert!(
            asked.elapsed() >= TASK_HISTORY_READ_WAIT,
            "{:?}",
            asked.elapsed()
        );
    }

    /// Two rulings on one task whose history route hangs share one read: it
    /// gives up after its own limit (`TASK_HISTORY_WAIT`), both are hidden,
    /// and no second request is made; a ruling after that reads again.
    #[tokio::test]
    async fn rulings_sharing_a_hung_history_read_make_one_request() {
        let site = serve_site(vec![(public(91), None)], 0).await;
        let origin = Origin {
            action_delay_ms: 60_000,
            ..Default::default()
        };
        let task = crate::chatsig::new_event_id();
        let (mut session, origin) = session_with_site(origin, &site).await;
        let (first, first_id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        let (second, second_id) = task_event(91, REFEREE, "confirm", Some(&task), &[]);
        session.send(&first).await;
        session.send(&second).await;
        let (claim, claim_id) = task_event(90, ALICE, "claim", Some(&task), &[]);
        session.send(&claim).await;
        let ups = session.ups_until_act(&claim_id, 8).await;
        assert!(
            !ups.iter()
                .any(|up| matches!(up, Up::Act { id, .. } if *id == first_id || *id == second_id)),
            "both hidden: {ups:?}"
        );
        assert_eq!(origin.action_reads.load(Ordering::SeqCst), 1, "one request");
        let (third, third_id) = task_event(91, REFEREE, "expire", Some(&task), &[]);
        session.send(&third).await;
        assert_eq!(session.went_up_as(&third_id, &task).await, None);
        assert_eq!(origin.action_reads.load(Ordering::SeqCst), 2, "read again");
    }

    /// A task's history that cannot be read is an error, not an empty one.
    #[tokio::test]
    async fn a_task_history_that_cannot_be_read_is_an_error() {
        let site = serve_site(vec![], 0).await;
        let (session, _) = session_with_site(Origin::default(), &site).await;
        assert!(session._handle.task_history("01NOSUCHTASK").await.is_err());
    }

    /// The rulings are exactly the receipt, the expiry and the review window
    /// closing.
    #[test]
    fn the_rulings_are_the_receipt_the_expiry_and_the_review_timeout() {
        let rules = spec("act-transitions.json");
        let mut verbs: Vec<&str> = rules["kinds"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|k| k["transitions"].as_array().unwrap())
            .map(|t| t["verb"].as_str().unwrap())
            .chain(["confirm", "offer", "claim"])
            .filter(|v| crate::act_transitions::is_ruling(v))
            .collect();
        verbs.sort_unstable();
        verbs.dedup();
        assert_eq!(verbs, ["auto-accept", "confirm", "expire"]);
    }
}
