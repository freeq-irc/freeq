mod agent_status;
mod app;
mod config;
mod editor;
mod presence;
mod ui;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::Parser;
use crossterm::ExecutableCommand;
use crossterm::event::{self, Event as CrosstermEvent};
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use editor::EditAction;
use freeq_sdk::auth::{ChallengeSigner, KeySigner, PdsSessionSigner};
use freeq_sdk::client::{self, ConnectConfig};
use freeq_sdk::crypto::PrivateKey;
use freeq_sdk::did::DidResolver;
use freeq_sdk::event::Event;
use freeq_sdk::oauth;
use freeq_sdk::pds;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use crate::app::App;

/// Minimal TUI client for IRC with AT Protocol authentication.
///
/// Just run `freeq-tui` to connect to irc.freeq.at with TLS.
/// Settings are saved to ~/.config/freeq/tui.toml and channels
/// are restored from your last session.
#[derive(Parser, Debug)]
#[command(name = "freeq-tui", version, about)]
struct Cli {
    /// Server address (host:port). Default: irc.freeq.at:6697
    #[arg(short = 's', long)]
    server: Option<String>,

    /// IRC nickname. Default: derived from handle or system username.
    #[arg(short = 'n', long)]
    nick: Option<String>,

    /// Connect with TLS (auto-detected for port 6697).
    #[arg(long)]
    tls: bool,

    /// Skip TLS certificate verification (for self-signed certs).
    #[arg(long)]
    tls_insecure: bool,

    /// Bluesky handle (e.g. alice.bsky.social).
    /// Opens browser for OAuth authorization (no password needed).
    /// If --app-password is also given, uses app-password auth instead.
    #[arg(long)]
    handle: Option<String>,

    /// App password for Bluesky authentication (legacy, skips OAuth).
    /// Can also be set via ATP_APP_PASSWORD env var.
    #[arg(long, env = "ATP_APP_PASSWORD")]
    app_password: Option<String>,

    /// DID to authenticate as (alternative to --handle, for crypto auth).
    #[arg(long)]
    did: Option<String>,

    /// Path to hex-encoded private key file (for crypto auth).
    #[arg(long)]
    key_file: Option<String>,

    /// Key type: secp256k1 (default) or ed25519.
    #[arg(long, default_value = "secp256k1")]
    key_type: String,

    /// Generate a new keypair for testing (crypto auth).
    #[arg(long)]
    gen_key: bool,

    /// Connect via iroh (QUIC, encrypted, NAT-traversing).
    /// Provide the server's iroh endpoint address instead of host:port.
    #[arg(long)]
    iroh_addr: Option<String>,

    /// Use vi keybindings for input editing (default: emacs).
    #[arg(long)]
    vi: bool,

    /// Force re-authentication (clears cached OAuth session).
    #[arg(long)]
    reauth: bool,

    /// Auto-join channels on connect (comma-separated).
    /// Example: -c '#hello,#general'
    #[arg(short = 'c', long = "channel")]
    channels: Option<String>,

    /// Send a message to a channel and exit (non-interactive).
    /// Requires -c to specify the channel.
    /// Example: --send "hello world" -c '#freeq'
    #[arg(long)]
    send: Option<String>,

    /// Save current CLI args as defaults in config file.
    #[arg(long)]
    save_config: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Load persistent config + session
    let cfg = config::Config::load();
    let session = config::Session::load();

    // --save-config: persist current CLI args and exit
    if cli.save_config {
        let mut new_cfg = cfg.clone();
        if let Some(ref s) = cli.server {
            new_cfg.server = Some(s.clone());
        }
        if let Some(ref n) = cli.nick {
            new_cfg.nick = Some(n.clone());
        }
        if let Some(ref h) = cli.handle {
            new_cfg.handle = Some(h.clone());
        }
        if cli.tls {
            new_cfg.tls = Some(true);
        }
        if cli.tls_insecure {
            new_cfg.tls_insecure = Some(true);
        }
        if cli.vi {
            new_cfg.vi = Some(true);
        }
        if let Some(ref ch) = cli.channels {
            new_cfg.channels = Some(
                ch.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
            );
        }
        if let Some(ref a) = cli.iroh_addr {
            new_cfg.iroh_addr = Some(a.clone());
        }
        new_cfg.save();
        let path = dirs::config_dir()
            .unwrap_or_default()
            .join("freeq")
            .join("tui.toml");
        eprintln!("Config saved to {}", path.display());
        return Ok(());
    }

    // Decide: interactive form vs. auto-connect
    // Show form when: no CLI args AND no saved handle (first run or guest-only history)
    // Auto-connect when: CLI args given OR saved session has a handle
    let resolved =
        if !config::has_explicit_cli_args(&cli) && !config::has_saved_session(&cfg, &session) {
            // First run or no saved identity → interactive setup
            match config::interactive_setup(&cfg, &session) {
                Some(r) => r,
                None => return Ok(()), // user cancelled
            }
        } else if config::has_explicit_cli_args(&cli) {
            // Explicit CLI args → merge normally, no form
            let r = config::Resolved::merge(&cli, &cfg, &session);
            eprintln!(
                "freeq-tui — server: {}, nick: {}, channels: {}",
                r.server,
                r.nick,
                if r.channels.is_empty() {
                    "(none)".to_string()
                } else {
                    r.channels.join(", ")
                },
            );
            if let Some(ref h) = r.handle {
                eprintln!("  handle: {h}");
            }
            r
        } else {
            // Saved session with handle → auto-reconnect
            let r = config::Resolved::merge(&cli, &cfg, &session);
            if let Some(ref h) = r.handle {
                eprintln!("freeq-tui — reconnecting as 🦋 {h} to {}", r.server);
            } else {
                eprintln!("freeq-tui — reconnecting to {}", r.server);
            }
            eprintln!(
                "  nick: {}, channels: {}",
                r.nick,
                if r.channels.is_empty() {
                    "(none)".to_string()
                } else {
                    r.channels.join(", ")
                },
            );
            r
        };

    // Build a CLI-like struct with resolved values for build_signer
    let effective_cli = Cli {
        server: Some(resolved.server.clone()),
        nick: Some(resolved.nick.clone()),
        handle: resolved.handle.clone(),
        tls: resolved.tls,
        tls_insecure: resolved.tls_insecure,
        vi: resolved.vi,
        channels: if resolved.channels.is_empty() {
            None
        } else {
            Some(resolved.channels.join(","))
        },
        iroh_addr: resolved.iroh_addr.clone(),
        app_password: cli.app_password.clone(),
        did: cli.did.clone(),
        key_file: cli.key_file.clone(),
        key_type: cli.key_type.clone(),
        gen_key: cli.gen_key,
        reauth: cli.reauth,
        send: cli.send.clone(),
        save_config: false,
    };

    let (signer, media_uploader, device_key) = build_signer(&effective_cli).await?;

    let auth_status = if signer.is_some() {
        "authenticating"
    } else {
        "guest"
    };

    // Transport priority: iroh > TCP/TLS
    let iroh_addr = if let Some(ref addr) = resolved.iroh_addr {
        Some(addr.clone())
    } else {
        eprintln!("Probing {} for iroh transport...", resolved.server);
        match client::discover_iroh_id(&resolved.server, resolved.tls, resolved.tls_insecure).await
        {
            Some(id) => {
                eprintln!("  Server advertises iroh: {}", &id[..16.min(id.len())]);
                Some(id)
            }
            None => {
                eprintln!(
                    "  No iroh available, using {}",
                    if resolved.tls { "TLS" } else { "TCP" }
                );
                None
            }
        }
    };

    let conn = if let Some(ref iroh_addr) = iroh_addr {
        eprintln!(
            "Connecting via iroh to {} as {} ({auth_status})...",
            &iroh_addr[..16.min(iroh_addr.len())],
            resolved.nick
        );
        client::establish_iroh_connection(iroh_addr).await?
    } else {
        eprintln!(
            "Connecting to {} as {} ({auth_status})...",
            resolved.server, resolved.nick
        );
        if resolved.tls {
            eprintln!("  (TLS enabled)");
        }

        client::establish_connection(&ConnectConfig {
            server_addr: resolved.server.clone(),
            nick: resolved.nick.clone(),
            user: resolved.nick.clone(),
            realname: "freeq tui".to_string(),
            tls: resolved.tls,
            tls_insecure: resolved.tls_insecure,
            web_token: None,
            websocket_url: None,
            ..Default::default()
        })
        .await?
    };

    let connect_config = ConnectConfig {
        server_addr: iroh_addr.as_deref().unwrap_or(&resolved.server).to_string(),
        nick: resolved.nick.clone(),
        user: resolved.nick.clone(),
        realname: "freeq tui".to_string(),
        tls: resolved.tls,
        tls_insecure: resolved.tls_insecure,
        web_token: None,
        websocket_url: None,
        // This device's key, and the way it reaches the account, for a
        // session that can publish one. Enrollment runs off the connect path
        // and a refusal never keeps the client out of the room. No
        // `key_lookup`: the TUI shows no mark and asks the server as before.
        device_key_store: device_key.as_ref().map(|d| d.store.clone()),
        enrollment: device_key.as_ref().map(|d| d.enrollment.clone()),
        device_label: device_key.as_ref().and_then(|d| d.label.clone()),
        fresh_sign_in: device_key.as_ref().is_some_and(|d| d.fresh_sign_in),
        ..Default::default()
    };

    let (mut handle, mut events) =
        client::connect_with_stream(conn, connect_config.clone(), signer.clone());

    // Auto-join channels
    for ch in &resolved.channels {
        let _ = handle.join(ch).await;
    }

    // ── Non-interactive send mode ──────────────────────────────────────
    if let Some(ref msg) = cli.send {
        let target_channel = resolved
            .channels
            .first()
            .ok_or_else(|| anyhow::anyhow!("--send requires -c <channel>"))?
            .clone();

        // Wait for registration + channel join to complete
        wait_to_send(&mut events, &target_channel, Duration::from_secs(15)).await?;

        // Send the message
        handle
            .send_tagged(&target_channel, msg, std::collections::HashMap::new())
            .await?;
        eprintln!("  sent to {target_channel}: {msg}");

        // Brief pause to let the server process and broadcast
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        handle.quit(Some("")).await?;
        eprintln!("done");
        return Ok(());
    }

    // Detect terminal image capabilities BEFORE entering raw mode
    #[cfg(feature = "inline-images")]
    let picker = match ratatui_image::picker::Picker::from_query_stdio() {
        Ok(p) => {
            eprintln!("Terminal image support: {:?}", p.capabilities());
            Some(p)
        }
        Err(_) => {
            eprintln!("No terminal image support; using text-only mode");
            None
        }
    };

    // Setup terminal
    enable_raw_mode()?;
    std::io::stdout().execute(EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(std::io::stdout());
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(&resolved.nick, resolved.vi);
    app.join_part = cfg.join_part.unwrap_or_default();
    if iroh_addr.is_some() {
        app.transport = app::Transport::Iroh;
        app.iroh_endpoint_id = iroh_addr.clone();
    } else if resolved.tls {
        app.transport = app::Transport::Tls;
    } else {
        app.transport = app::Transport::Tcp;
    }
    app.server_addr = resolved.server.clone();
    app.connected_at = Some(std::time::Instant::now());
    app.media_uploader = media_uploader;
    fetch_server_signing_kids(&app);
    #[cfg(feature = "inline-images")]
    {
        app.picker = picker;
    }

    // Whether a refusal says to restart with --reauth.
    app.reauth_helps = reauth_helps(resolved.handle.as_deref(), signer.is_some());
    let mut reconnect_info = Some(ReconnectInfo {
        config: reconnect_config(&connect_config),
        signer: signer.clone(),
        channels: resolved.channels.clone(),
        _iroh_addr: iroh_addr.clone(),
    });

    let result = run_app(
        &mut terminal,
        &mut app,
        &mut handle,
        &mut events,
        &mut reconnect_info,
    )
    .await;

    // Save session state on exit (channels, server, nick, handle)
    let open_channels: Vec<String> = app
        .buffers
        .keys()
        .filter(|k| k.starts_with('#') || k.starts_with('&'))
        .cloned()
        .collect();
    config::Session {
        server: Some(resolved.server),
        nick: Some(app.nick.clone()),
        handle: resolved.handle,
        channels: open_channels,
    }
    .save();

    // Restore terminal
    disable_raw_mode()?;
    std::io::stdout().execute(LeaveAlternateScreen)?;

    result
}

type SignerResult = (
    Option<Arc<dyn ChallengeSigner>>,
    Option<app::MediaUploader>,
    Option<DeviceKeySetup>,
);

// The scope the TUI signs in with: identity, plus permission to write the
// account's device and agent key records. Shared with every other client.
use freeq_oauth::ENROLL_SCOPE;

/// Where this device's key lives, and how it reaches the account. Only an
/// OAuth session can publish, so only that path fills this in.
struct DeviceKeySetup {
    store: Arc<dyn freeq_sdk::device_key::DeviceKeyStore>,
    enrollment: Arc<dyn freeq_sdk::device_key::Enrollment>,
    label: Option<String>,
    /// The session came from a sign-in just now, not from the cache.
    fresh_sign_in: bool,
}

/// This device's key file, beside the session cache it belongs to.
fn device_key_path(handle: &str) -> std::path::PathBuf {
    let config_dir = dirs::config_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    config_dir
        .join("freeq-tui")
        .join(format!("{handle}.device-key.json"))
}

/// Publishes this device's key record with the signed-in session's own DPoP
/// key. A refusal from the account is `NeedsSignIn`; everything else is a
/// failure the SDK retries on the next connect.
struct SessionEnrollment {
    session: oauth::OAuthSession,
}

impl freeq_sdk::device_key::Enrollment for SessionEnrollment {
    fn publish(
        &self,
        record: freeq_sdk::identity_records::DeviceKeyRecord,
        _signer_public_key: String,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = freeq_sdk::device_key::EnrollOutcome> + Send>,
    > {
        let session = self.session.clone();
        Box::pin(async move {
            use freeq_sdk::device_key::EnrollOutcome;
            use freeq_sdk::identity_records::{PublishError, publish_record};
            let value = match serde_json::to_value(&record) {
                Ok(value) => value,
                Err(e) => return EnrollOutcome::Failed(e.to_string()),
            };
            match publish_record(&session, &value).await {
                Ok(uri) => EnrollOutcome::Published { uri },
                Err(PublishError::NeedsSignIn(_)) => EnrollOutcome::NeedsSignIn,
                Err(PublishError::Failed(e)) => EnrollOutcome::Failed(e.to_string()),
            }
        })
    }
}

/// The store, the enrollment and the label for a signed-in session.
/// `fresh_sign_in`: the session came from `oauth::login` just now.
fn device_key_setup(session: &oauth::OAuthSession, fresh_sign_in: bool) -> DeviceKeySetup {
    DeviceKeySetup {
        store: Arc::new(freeq_sdk::device_key::FileDeviceKeyStore::new(
            device_key_path(&session.handle),
        )),
        enrollment: Arc::new(SessionEnrollment {
            session: session.clone(),
        }),
        label: whoami::fallible::hostname().ok(),
        fresh_sign_in,
    }
}

fn make_oauth_uploader(session: &oauth::OAuthSession) -> app::MediaUploader {
    app::MediaUploader {
        did: session.did.clone(),
        pds_url: session.pds_url.clone(),
        access_token: session.access_token.clone(),
        dpop_key: Some(session.dpop_key.clone()),
        dpop_nonce: session.dpop_nonce.clone(),
    }
}

async fn build_signer(cli: &Cli) -> Result<SignerResult> {
    // Option 1: Bluesky login via handle
    if let Some(ref handle) = cli.handle {
        if let Some(ref password) = cli.app_password {
            // Legacy: app-password auth
            eprintln!("Authenticating to Bluesky as {handle} (app password)...");
            let resolver = DidResolver::http();
            let (session, pds_url) = pds::create_session(handle, password, &resolver).await?;
            eprintln!("  DID: {}", session.did);
            eprintln!("  Handle: {}", session.handle);
            eprintln!("  PDS: {pds_url}");
            let uploader = app::MediaUploader {
                did: session.did.clone(),
                pds_url: pds_url.clone(),
                access_token: session.access_jwt.clone(),
                dpop_key: None,
                dpop_nonce: None,
            };
            return Ok((
                Some(Arc::new(PdsSessionSigner::new_with_refresh(
                    session.did,
                    session.access_jwt,
                    session.refresh_jwt,
                    pds_url,
                ))),
                Some(uploader),
                // An app-password session cannot write records, so this path
                // keeps its per-connection key and publishes nothing.
                None,
            ));
        } else {
            // Try cached session first (unless --reauth)
            let cache_path = oauth::default_session_path(handle);
            if cli.reauth {
                eprintln!("Re-authenticating (--reauth)...");
                let _ = std::fs::remove_file(&cache_path);
            }
            if cache_path.exists() {
                eprintln!("Found cached session, validating...");
                match oauth::OAuthSession::load(&cache_path, ENROLL_SCOPE) {
                    Ok(cached) => match cached.validate().await {
                        Ok(session) => {
                            eprintln!("  Cached session valid for {}", session.did);
                            let _ = session.save(&cache_path);
                            let uploader = make_oauth_uploader(&session);
                            let device_key = device_key_setup(&session, false);
                            return Ok((
                                Some(Arc::new(PdsSessionSigner::new_oauth(
                                    session.did,
                                    session.access_token,
                                    session.pds_url,
                                    session.dpop_key,
                                    session.dpop_nonce,
                                ))),
                                Some(uploader),
                                Some(device_key),
                            ));
                        }
                        Err(e) => {
                            eprintln!("  Cached session expired: {e}");
                            let _ = std::fs::remove_file(&cache_path);
                        }
                    },
                    Err(e) => {
                        eprintln!("  Failed to load cache: {e}");
                        let _ = std::fs::remove_file(&cache_path);
                    }
                }
            }

            // OAuth flow — opens browser, no password needed
            eprintln!("Logging in as {handle} via OAuth...");
            let session = oauth::login(handle, ENROLL_SCOPE).await?;
            eprintln!("  DID: {}", session.did);
            eprintln!("  Handle: {}", session.handle);
            eprintln!("  PDS: {}", session.pds_url);

            if let Err(e) = session.save(&cache_path) {
                eprintln!("  Warning: failed to cache session: {e}");
            } else {
                eprintln!("  Session cached to {}", cache_path.display());
            }

            // Save handle to config so future `freeq-tui` (no args) auto-reconnects
            let mut cfg = config::Config::load();
            if cfg.handle.as_deref() != Some(handle) {
                cfg.handle = Some(handle.to_string());
                cfg.save();
            }

            let uploader = make_oauth_uploader(&session);
            let device_key = device_key_setup(&session, true);
            return Ok((
                Some(Arc::new(PdsSessionSigner::new_oauth(
                    session.did,
                    session.access_token,
                    session.pds_url,
                    session.dpop_key,
                    session.dpop_nonce,
                ))),
                Some(uploader),
                Some(device_key),
            ));
        }
    }

    // Option 2: Crypto auth with generated key
    if cli.gen_key {
        let private_key = match cli.key_type.as_str() {
            "ed25519" => PrivateKey::generate_ed25519(),
            _ => PrivateKey::generate_secp256k1(),
        };
        let multibase = private_key.public_key_multibase();
        let did = cli
            .did
            .clone()
            .unwrap_or_else(|| "did:plc:generated-test-key".to_string());
        eprintln!("Generated {} keypair:", cli.key_type);
        eprintln!("  DID: {did}");
        eprintln!("  Public key (multibase): {multibase}");
        return Ok((Some(Arc::new(KeySigner::new(did, private_key))), None, None));
    }

    // Option 3: Crypto auth with DID + key file
    if let Some(ref did) = cli.did {
        let private_key = if let Some(ref path) = cli.key_file {
            let hex_str = std::fs::read_to_string(path)?.trim().to_string();
            let bytes =
                hex::decode(&hex_str).map_err(|e| anyhow::anyhow!("Bad hex in key file: {e}"))?;
            match cli.key_type.as_str() {
                "ed25519" => PrivateKey::ed25519_from_bytes(&bytes)?,
                _ => PrivateKey::secp256k1_from_bytes(&bytes)?,
            }
        } else {
            eprintln!("Warning: --did without --key-file. Generating ephemeral key.");
            match cli.key_type.as_str() {
                "ed25519" => PrivateKey::generate_ed25519(),
                _ => PrivateKey::generate_secp256k1(),
            }
        };
        return Ok((
            Some(Arc::new(KeySigner::new(did.clone(), private_key))),
            None,
            None,
        ));
    }

    // No auth — guest mode
    Ok((None, None, None))
}

/// The config a reconnect uses: the first connect's, minus the new sign-in,
/// which only that connect follows.
fn reconnect_config(config: &ConnectConfig) -> ConnectConfig {
    ConnectConfig {
        fresh_sign_in: false,
        ..config.clone()
    }
}

/// State needed to reconnect after a disconnect.
struct ReconnectInfo {
    config: ConnectConfig,
    signer: Option<Arc<dyn ChallengeSigner>>,
    channels: Vec<String>,
    _iroh_addr: Option<String>,
}

async fn run_app(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    app: &mut App,
    handle: &mut client::ClientHandle,
    events: &mut tokio::sync::mpsc::Receiver<Event>,
    reconnect_info: &mut Option<ReconnectInfo>,
) -> Result<()> {
    loop {
        terminal.draw(|f| ui::draw(f, app))?;
        // Check for encoding errors from image rendering
        #[cfg(feature = "inline-images")]
        {
            for proto in app.image_protos.values_mut() {
                if let Some(Err(e)) = proto.last_encoding_result() {
                    tracing::warn!("Image encoding error: {e}");
                }
            }
        }

        let has_crossterm_event =
            tokio::task::block_in_place(|| event::poll(Duration::from_millis(16)))?;

        if has_crossterm_event {
            let evt = tokio::task::block_in_place(event::read)?;
            if let CrosstermEvent::Key(key) = evt {
                // Close net popup on Escape
                if app.show_net_popup {
                    use crossterm::event::KeyCode;
                    if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
                        app.show_net_popup = false;
                        continue;
                    }
                }
                let action = app.editor.handle_key(key);
                match action {
                    EditAction::Submit => {
                        let input = app.input_take();
                        if !input.is_empty() {
                            process_input(app, handle, &input).await?;
                        }
                    }
                    EditAction::HistoryUp => app.history_up(),
                    EditAction::HistoryDown => app.history_down(),
                    EditAction::Complete => try_nick_complete(app),
                    EditAction::NextBuffer => app.next_buffer(),
                    EditAction::PrevBuffer => app.prev_buffer(),
                    EditAction::ScrollUp(n) => {
                        let (auto_fetch_target, auto_fetch_anchor) = {
                            if let Some(buf) = app.buffers.get_mut(&app.active_buffer) {
                                buf.scroll = buf.scroll.saturating_add(n);
                                // Heuristic: when scroll puts us within ~20 lines
                                // of the top of what's loaded, request more.
                                let near_top =
                                    buf.scroll.saturating_add(20) >= buf.messages.len() as u16;
                                let eligible = near_top
                                    && !buf.history_in_flight
                                    && !buf.history_exhausted
                                    && (buf.name.starts_with('#') || buf.name.starts_with('&'));
                                let oldest = if eligible {
                                    buf.oldest_msgid().map(String::from)
                                } else {
                                    None
                                };
                                if let Some(anchor) = oldest {
                                    buf.history_in_flight = true;
                                    (Some(buf.name.clone()), Some(anchor))
                                } else {
                                    (None, None)
                                }
                            } else {
                                (None, None)
                            }
                        };
                        if let (Some(target), Some(anchor)) = (auto_fetch_target, auto_fetch_anchor)
                            && handle.history_before(&target, &anchor, 50).await.is_err()
                            && let Some(buf) = app.buffers.get_mut(&app.active_buffer)
                        {
                            // Failed to send — clear the flag so a future
                            // scroll attempt can retry.
                            buf.history_in_flight = false;
                        }
                    }
                    EditAction::ScrollDown(n) => {
                        if let Some(buf) = app.buffers.get_mut(&app.active_buffer) {
                            buf.scroll = buf.scroll.saturating_sub(n);
                        }
                    }
                    EditAction::Quit => {
                        let _ = handle.quit(Some("bye")).await;
                        // Give the background writer task time to flush QUIT to the server.
                        // Without this, the process exits before the TCP write completes
                        // and the server never sees the QUIT — leaving a ghost session
                        // until ping timeout.
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                        app.should_quit = true;
                    }
                    EditAction::None => {}
                }
            }
        }

        // Drain IRC events
        while let Ok(evt) = events.try_recv() {
            process_irc_event(app, evt, handle);
        }

        // A WHOIS answer drained above may have named a peer we're holding a
        // first DM for — send it now, signed, rather than a tick later.
        flush_pending_dms(app, handle).await;

        // Drain P2P events
        {
            let mut p2p_evts = Vec::new();
            if let Some(ref mut p2p_rx) = app.p2p_event_rx {
                while let Ok(evt) = p2p_rx.try_recv() {
                    p2p_evts.push(evt);
                }
            }
            for evt in p2p_evts {
                process_p2p_event(app, evt);
            }
        }

        // Backfill: when a DM buffer is the active one and we haven't yet
        // pulled its history this session, request it once. Channels get
        // history pushed on JOIN; DMs have no JOIN, so opening one would
        // otherwise show only messages that arrive live.
        maybe_fetch_history(app, handle).await;

        // Drain background task results
        if let Some(mut bg_rx) = app.bg_result_rx.take() {
            while let Ok(result) = bg_rx.try_recv() {
                match result {
                    crate::app::BgResult::ServerSigningKids(kids) => {
                        app.server_key_set_arrived(kids);
                    }
                    crate::app::BgResult::VerifyLines(buf, lines) => {
                        for line in &lines {
                            app.buffer_mut(&buf).push_system(line);
                        }
                    }
                    crate::app::BgResult::ProfileLines(buf, lines, avatar_url) => {
                        for line in &lines {
                            // Skip the 🖼 avatar-URL line — we render it as inline image below
                            if avatar_url.is_some() && line.starts_with("  🖼") {
                                continue;
                            }
                            app.buffer_mut(&buf).push_system(&format!("*** {line}"));
                        }
                        // Add avatar as inline image if available
                        if let Some(ref url) = avatar_url {
                            app.buffer_mut(&buf).push_system("***");
                            // Set image_url on the message we just pushed
                            if let Some(last) = app.buffer_mut(&buf).messages.back_mut() {
                                last.image_url = Some(url.clone());
                            }
                        }
                    }
                }
            }
            app.bg_result_rx = Some(bg_rx);
        }

        // Auto-reconnect logic
        if app.reconnect_pending {
            if app.reconnect_at.is_none() {
                // Schedule first reconnect attempt
                app.reconnect_at = Some(std::time::Instant::now() + app.reconnect_delay);
                let secs = app.reconnect_delay.as_secs();
                app.connection_state = format!("reconnecting in {secs}s");
                app.status_msg(&format!("Will reconnect in {secs}s..."));
            }

            if let Some(at) = app.reconnect_at
                && std::time::Instant::now() >= at
            {
                app.reconnect_at = None;
                app.reconnect_pending = false;

                if let Some(ri) = reconnect_info.as_ref() {
                    app.status_msg("Reconnecting...");
                    app.connection_state = "connecting".to_string();
                    // The wait grows at every attempt, the SDK's schedule,
                    // so a server that takes the socket and then refuses or
                    // defers the sign-in is not tried every second; it
                    // starts again once the server lets the TUI in.
                    app.reconnect_delay =
                        client::ReconnectConfig::default().next_delay(app.reconnect_delay);

                    match client::establish_connection(&ri.config).await {
                        Ok(conn) => {
                            let (new_handle, new_events) = client::connect_with_stream(
                                conn,
                                ri.config.clone(),
                                ri.signer.clone(),
                            );
                            *handle = new_handle;
                            *events = new_events;

                            // Re-join channels
                            for ch in &ri.channels {
                                let _ = handle.join(ch).await;
                            }
                            // Also rejoin any channels we were in (from buffers)
                            for buf_name in app.buffers.keys() {
                                if (buf_name.starts_with('#') || buf_name.starts_with('&'))
                                    && !ri.channels.iter().any(|c| c.eq_ignore_ascii_case(buf_name))
                                {
                                    let _ = handle.join(buf_name).await;
                                }
                            }

                            app.connected_at = Some(std::time::Instant::now());
                            // Said at Registered, once the server has let
                            // the TUI in; it may yet refuse or defer it.
                            app.reconnecting = true;
                        }
                        Err(e) => {
                            let secs = app.reconnect_delay.as_secs();
                            app.connection_state = format!("reconnecting in {secs}s");
                            app.status_msg(&format!(
                                "Reconnect failed: {e}. Retrying in {secs}s..."
                            ));
                            app.reconnect_pending = true;
                            app.reconnect_at =
                                Some(std::time::Instant::now() + app.reconnect_delay);
                        }
                    }
                } else {
                    app.status_msg("Cannot reconnect: no connection info available");
                    app.should_quit = true;
                }
            }
        }

        if app.should_quit {
            break;
        }
    }

    Ok(())
}

fn process_p2p_event(app: &mut App, event: freeq_sdk::p2p::P2pEvent) {
    use freeq_sdk::p2p::P2pEvent;
    match event {
        P2pEvent::EndpointReady { endpoint_id } => {
            app.status_msg(&format!("P2P endpoint ready: {endpoint_id}"));
        }
        P2pEvent::PeerConnected { peer_id } => {
            let short = &peer_id[..8.min(peer_id.len())];
            let buffer_key = format!("p2p:{short}");
            app.buffer_mut(&buffer_key)
                .push_system(&format!("🔗 Peer connected: {peer_id}"));
            app.status_msg(&format!("P2P peer connected: {short}…"));
        }
        P2pEvent::PeerDisconnected { peer_id } => {
            let short = &peer_id[..8.min(peer_id.len())];
            let buffer_key = format!("p2p:{short}");
            app.buffer_mut(&buffer_key)
                .push_system(&format!("🔌 Peer disconnected: {peer_id}"));
        }
        P2pEvent::DirectMessage { peer_id, text } => {
            let short = &peer_id[..8.min(peer_id.len())];
            let buffer_key = format!("p2p:{short}");
            app.chat_msg(&buffer_key, &format!("{short}…"), &text);
        }
        P2pEvent::Error { message } => {
            app.status_msg(&format!("P2P error: {message}"));
        }
    }
}

/// The one-shot send's wait, within `timeout`: for the server to let it in,
/// through the SDK's shared wait, whose error on a refusal or a try-again is
/// the server's sentence (a one-shot command cannot wait for the server),
/// and then for the join of `channel` to complete.
async fn wait_to_send(
    events: &mut tokio::sync::mpsc::Receiver<Event>,
    channel: &str,
    timeout: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    client::wait_for_registration(events, timeout).await?;
    eprintln!("  registered");
    loop {
        tokio::select! {
            event = events.recv() => {
                match event {
                    Some(Event::NamesEnd { channel: joined })
                        if joined.eq_ignore_ascii_case(channel) => {
                            eprintln!("  joined {joined}");
                            return Ok(());
                        }
                    Some(Event::AuthFailed { reason } | Event::SigningKeyRefused { reason }) => {
                        anyhow::bail!("{reason}");
                    }
                    Some(Event::Disconnected { reason }) => {
                        anyhow::bail!("Disconnected: {reason}");
                    }
                    None => {
                        anyhow::bail!("Connection closed unexpectedly");
                    }
                    _ => {}
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                anyhow::bail!("Timed out waiting to join {channel} (registered but couldn't join — check channel policy)");
            }
        }
    }
}

/// Whether restarting with `--reauth` can sign this TUI in again: it signed
/// in with a handle, in a browser or with an app password. `--reauth` drops
/// the cached browser session, and an app password signs in afresh at each
/// start; a key-file or generated-key sign-in has nothing to sign in again,
/// and a guest none.
fn reauth_helps(handle: Option<&str>, signs_in: bool) -> bool {
    signs_in && handle.is_some()
}

/// The server refused this TUI's key or its sign-in for good: a reconnect
/// would be refused again, so the TUI stays down (`signed_out` keeps the
/// disconnect that follows from scheduling one) and says why, once. A TUI
/// that signed in with a handle is told how to sign in again; any other gets
/// the sentence alone, which already says what the server requires.
fn refused(app: &mut App, reason: &str) {
    app.signed_out = true;
    app.sentence_shown = true;
    let reauth_helps = app.reauth_helps;
    let active = app.active_buffer.clone();
    let buf = app.buffer_mut(&active);
    buf.push_system(reason);
    if reauth_helps {
        buf.push_system(crate::app::REAUTH_LINE);
    }
}

fn process_irc_event(app: &mut App, event: Event, _handle: &client::ClientHandle) {
    match event {
        // Nick<->DID binding learned. Adopted in the TUI's DID-DM pass;
        // ignored until then (this keeps the build from breaking, no more).
        Event::MemberDid { nick, did } => {
            // A nick↔DID binding was learned: remember the display name and
            // fold any nick-keyed DM thread into the DID-keyed one.
            app.record_member_did(&nick, &did);
        }
        Event::Connected => {
            app.connection_state = "connected".to_string();
            app.status_msg(&format!(
                "Connected to server via {}",
                app.transport.description()
            ));
        }
        Event::Registered { nick } => {
            app.connection_state = "registered".to_string();
            // Let in: the next reconnect starts the wait from the beginning,
            // and a later try-again is said again.
            app.reconnect_delay = client::ReconnectConfig::default().initial_delay;
            app.told_retry = false;
            app.nick = nick.clone();
            if std::mem::take(&mut app.reconnecting) {
                app.status_msg("Reconnected!");
            }
            app.status_msg(&format!("Registered as {nick}"));
        }
        Event::Authenticated { did } => {
            app.authenticated_did = Some(did.clone());
            app.status_msg(&format!("Authenticated as {did}"));
        }
        Event::AuthFailed { reason } | Event::SigningKeyRefused { reason } => {
            refused(app, &reason);
        }
        Event::AuthFailedRetry { reason } => {
            // The SDK has ended this connection; the TUI's loop reconnects on
            // its growing wait. Said once until the server lets the TUI in,
            // as the web does, not at every attempt.
            app.sentence_shown = true;
            if app.note_retry() {
                let active = app.active_buffer.clone();
                app.buffer_mut(&active).push_system(&reason);
            }
        }
        Event::Joined { channel, nick, .. } => {
            let cloak = app
                .nick_hosts
                .get(&nick.to_lowercase())
                .filter(|h| h.starts_with("freeq/"))
                .cloned();
            let buf = app.buffer_mut(&channel);
            if !buf.nicks.iter().any(|n| {
                let bare = n.trim_start_matches(['@', '+']);
                bare == nick
            }) {
                buf.nicks.push(nick.clone());
            }
            match cloak {
                Some(host) => buf.push_system(&format!("{nick} [{host}] has joined")),
                None => buf.push_system(&format!("{nick} has joined")),
            }
            if nick == app.nick {
                app.active_buffer = channel.to_lowercase();
            }
        }
        Event::Parted { channel, nick } => {
            let buf = app.buffer_mut(&channel);
            buf.nicks.retain(|n| {
                let bare = n.trim_start_matches(['@', '+']);
                bare != nick
            });
            buf.push_system(&format!("{nick} has left"));
        }
        Event::Message {
            from,
            target,
            text,
            tags,
            dm_key,
            ..
        } => {
            // DID is the identity. Render our own messages under our current
            // nick no matter which client alias sent them — a TUI as `-n nap`,
            // a web session as the handle nick `zapnap` — so one DID reads as
            // one person, and /edit and /delete (which select own messages by
            // nick) then find them all. Guarded by the `account` tag equalling
            // our DID so a peer with no account tag is never mistaken for us.
            let from = if app
                .authenticated_did
                .as_deref()
                .is_some_and(|my| tags.get("account").map(String::as_str) == Some(my))
            {
                app.nick.clone()
            } else {
                from
            };
            // One conversation, one buffer: channels key by name; DMs key
            // by the SDK's dm_key (peer DID when known, else nick) so an
            // echo and the peer's reply land in the same thread.
            let buf_name = if target.starts_with('#') || target.starts_with('&') {
                target.clone()
            } else {
                dm_key.clone().unwrap_or_else(|| {
                    if from == app.nick {
                        target.clone()
                    } else {
                        from.clone()
                    }
                })
            };
            // Try E2EE decryption if we have a key for this channel
            let (text, was_encrypted) = {
                let buf_key = crate::app::buffer_key(&buf_name);
                if let Some(key) = app.channel_keys.get(&buf_key) {
                    if freeq_sdk::e2ee::is_encrypted(&text) {
                        match freeq_sdk::e2ee::decrypt(key, &text) {
                            Ok(plaintext) => (plaintext, true),
                            Err(_) => {
                                // Wrong key or tampered — show error inline
                                (
                                    "🔒 [encrypted message — wrong key or corrupted]".to_string(),
                                    false,
                                )
                            }
                        }
                    } else {
                        // We have a key but this message isn't encrypted
                        // (could be from a user who hasn't enabled E2EE)
                        (text.clone(), false)
                    }
                } else if freeq_sdk::e2ee::is_encrypted(&text) {
                    // Encrypted but we don't have the key
                    (
                        "🔒 [encrypted message — use /encrypt <passphrase> to decrypt]".to_string(),
                        false,
                    )
                } else {
                    (text.clone(), false)
                }
            };
            let _ = was_encrypted; // may be used later for UI indicators

            let timestamp = format_timestamp(&tags);
            let timestamp_ms = parse_timestamp_ms(&tags);
            let batch_id = tags.get("batch");
            // Validate untrusted tag values before they enter our state.
            // A malicious peer could craft msgids/reply-targets containing
            // CR/LF (IRC command injection), whitespace (param-splitting),
            // or terminal escapes (cursor takeover when displayed).
            let msgid = tags
                .get("msgid")
                .filter(|v| crate::app::is_valid_msgid(v))
                .cloned();
            let reply_to = tags
                .get("+reply")
                .filter(|v| crate::app::is_valid_msgid(v))
                .cloned();
            let (_, account, refetch) = signature_of(
                &tags,
                &app.server_signing_kids,
                &app.server_kids_refetched,
                &mut app.server_kids_refetch_pending,
            );
            if refetch {
                fetch_server_signing_kids(app);
            }
            // Pin/unpin: server sends a NOTICE CTCP ACTION with a tag. Update
            // the channel's pin set; let the action message itself fall through
            // so the user sees who pinned what.
            if target.starts_with('#') || target.starts_with('&') {
                if let Some(pinned_id) = tags
                    .get("+freeq.at/pin")
                    .filter(|v| crate::app::is_valid_msgid(v))
                {
                    app.buffer_mut(&target).add_pinned(pinned_id);
                } else if let Some(unpinned_id) = tags
                    .get("+freeq.at/unpin")
                    .filter(|v| crate::app::is_valid_msgid(v))
                {
                    app.buffer_mut(&target).pinned.remove(unpinned_id);
                }
            }

            // Edit message: rewrite the original in place; don't push a new line.
            if let Some(original_msgid) = tags
                .get("+draft/edit")
                .filter(|v| crate::app::is_valid_msgid(v))
            {
                let applied = app.apply_edit(
                    &from,
                    batch_id.map(|s| s.as_str()),
                    &buf_name,
                    original_msgid,
                    msgid.as_deref(),
                    &text,
                );
                // Original nowhere on screen (outside the replay window, or
                // we joined after it was sent): show the current text as its
                // own line rather than dropping the content — keyed by the
                // message's identity, the original msgid, never the
                // revision's wire id.
                if !applied {
                    push_line_to_buffer(
                        app,
                        batch_id,
                        &buf_name,
                        timestamp_ms,
                        crate::app::BufferLine {
                            timestamp: timestamp.clone(),
                            from: from.clone(),
                            text: text.clone(),
                            is_system: false,
                            image_url: None,
                            msgid: Some(original_msgid.clone()),
                            is_edited: true,
                            is_deleted: false,
                            reply_to: reply_to.clone(),
                            edit_of: Some(original_msgid.clone()),
                            account: account.clone(),
                        },
                    );
                }
                return;
            }

            // Check for media attachment in tags
            let media = freeq_sdk::media::MediaAttachment::from_tags(&tags);

            // Detect CTCP ACTION (/me)
            if text.starts_with('\x01') && text.ends_with('\x01') {
                let inner = &text[1..text.len() - 1];
                if let Some(action) = inner.strip_prefix("ACTION ") {
                    push_line_to_buffer(
                        app,
                        batch_id,
                        &buf_name,
                        timestamp_ms,
                        crate::app::BufferLine {
                            timestamp: timestamp.clone(),
                            from: String::new(),
                            text: format!("* {from} {action}"),
                            is_system: true,
                            image_url: None,
                            msgid: msgid.clone(),
                            is_edited: false,
                            is_deleted: false,
                            reply_to: reply_to.clone(),
                            edit_of: None,
                            account: account.clone(),
                        },
                    );
                }
            } else if let Some(ref media) = media {
                // Rich media message
                let display = format_media_display(media);
                let img_url = if media.content_type.starts_with("image/") {
                    Some(media.url.clone())
                } else {
                    None
                };
                // Trigger background fetch if it's an image
                if let Some(ref url) = img_url {
                    fetch_image_if_needed(&app.image_cache, url);
                }
                push_line_to_buffer(
                    app,
                    batch_id,
                    &buf_name,
                    timestamp_ms,
                    crate::app::BufferLine {
                        timestamp: timestamp.clone(),
                        from: from.clone(),
                        text: display,
                        is_system: false,
                        image_url: img_url,
                        msgid: msgid.clone(),
                        is_edited: false,
                        is_deleted: false,
                        reply_to: reply_to.clone(),
                        edit_of: None,
                        account: account.clone(),
                    },
                );
            } else {
                // Check for link preview in tags
                let link_preview = freeq_sdk::media::LinkPreview::from_tags(&tags);
                if let Some(preview) = link_preview {
                    let display = format_link_preview(&preview);
                    push_line_to_buffer(
                        app,
                        batch_id,
                        &buf_name,
                        timestamp_ms,
                        crate::app::BufferLine {
                            timestamp: timestamp.clone(),
                            from: from.clone(),
                            text: display,
                            is_system: false,
                            image_url: None,
                            msgid: msgid.clone(),
                            is_edited: false,
                            is_deleted: false,
                            reply_to: reply_to.clone(),
                            edit_of: None,
                            account: account.clone(),
                        },
                    );
                } else {
                    push_line_to_buffer(
                        app,
                        batch_id,
                        &buf_name,
                        timestamp_ms,
                        crate::app::BufferLine {
                            timestamp: timestamp.clone(),
                            from: from.clone(),
                            text: text.clone(),
                            is_system: false,
                            image_url: None,
                            msgid: msgid.clone(),
                            is_edited: false,
                            is_deleted: false,
                            reply_to: reply_to.clone(),
                            edit_of: None,
                            account: account.clone(),
                        },
                    );

                    // Note: auto-fetch of link previews disabled.
                    // Use /preview <url> to manually fetch + share a preview.
                    // Auto-fetching arbitrary URLs from messages is a privacy/security risk
                    // (leaks IP to URL host, potential SSRF, sends messages on user's behalf).
                }
            }
        }
        Event::BatchStart {
            id,
            batch_type,
            target,
        } => {
            app.start_batch_typed(&id, &target, &batch_type);
        }
        Event::BatchEnd { id } => {
            app.end_batch(&id);
        }
        // A task event is the parse of a TAGMSG that arrives raw below too,
        // and the TUI draws no task cards yet — ignored until it does.
        Event::Act { .. } => {}
        Event::TagMsg {
            from,
            target,
            tags,
            dm_key,
            ..
        } => {
            // Same conversation keying as Event::Message.
            let buf_name = if target.starts_with('#') || target.starts_with('&') {
                target.clone()
            } else {
                dm_key.clone().unwrap_or_else(|| {
                    if from == app.nick {
                        target.clone()
                    } else {
                        from.clone()
                    }
                })
            };
            // Delete: mark the target line as deleted; don't display a new line.
            if let Some(deleted_msgid) = tags
                .get("+draft/delete")
                .filter(|v| crate::app::is_valid_msgid(v))
            {
                let batch_id = tags.get("batch").map(|s| s.as_str());
                app.apply_delete(&from, batch_id, &buf_name, deleted_msgid);
                return;
            }
            // Handle reactions, added and withdrawn. Both keep the buffer's
            // reaction ledger current — that's what `/unreact` reads to find
            // which message a reaction of ours is on.
            let reacted = freeq_sdk::media::Reaction::from_tags(&tags).map(|r| (r.emoji, true));
            let unreacted = tags
                .get("+freeq.at/unreact")
                .map(|emoji| (emoji.clone(), false));
            if let Some((emoji, added)) = reacted.or(unreacted) {
                let target_msgid = tags
                    .get("+reply")
                    .filter(|v| crate::app::is_valid_msgid(v))
                    .cloned();
                let target_preview = target_msgid
                    .as_deref()
                    .and_then(|id| {
                        app.buffers
                            .get(&crate::app::buffer_key(&buf_name))?
                            .find_by_msgid(id)
                    })
                    .map(|line| {
                        let snippet: String = line.text.chars().take(40).collect();
                        if line.text.chars().count() > 40 {
                            format!(" → \"{snippet}…\"")
                        } else {
                            format!(" → \"{snippet}\"")
                        }
                    })
                    .unwrap_or_default();
                if let Some(ref id) = target_msgid {
                    let buf = app.buffer_mut(&buf_name);
                    if added {
                        buf.add_reaction(id, &from, &emoji);
                    } else {
                        buf.remove_reaction(id, &from, &emoji);
                    }
                }
                let verb = if added { "reacted" } else { "removed" };
                app.buffer_mut(&buf_name).push(crate::app::BufferLine {
                    timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                    from: String::new(),
                    text: format!("  {from} {verb} {emoji}{target_preview}"),
                    is_system: true,
                    image_url: None,
                    msgid: None,
                    is_edited: false,
                    is_deleted: false,
                    reply_to: None,
                    edit_of: None,
                    account: None,
                });
            }
        }
        Event::ModeChanged {
            channel,
            mode,
            arg,
            set_by,
        } => {
            let msg = match &arg {
                Some(a) => format!("{set_by} sets mode {mode} {a}"),
                None => format!("{set_by} sets mode {mode}"),
            };
            app.buffer_mut(&channel).push_system(&msg);

            // Update nick prefixes for +o/-o/+v/-v
            if let Some(ref target_nick) = arg {
                let buf = app.buffer_mut(&channel);
                let bare = target_nick.trim_start_matches(['@', '+']);
                match mode.as_str() {
                    "+o" => {
                        // Remove any existing entry, add with @
                        buf.nicks
                            .retain(|n| n.trim_start_matches(['@', '+']) != bare);
                        buf.nicks.push(format!("@{bare}"));
                    }
                    "-o" => {
                        buf.nicks
                            .retain(|n| n.trim_start_matches(['@', '+']) != bare);
                        buf.nicks.push(bare.to_string());
                    }
                    "+v" => {
                        // Only add + if not already an op
                        let was_op = buf.nicks.iter().any(|n| n == &format!("@{bare}"));
                        if !was_op {
                            buf.nicks
                                .retain(|n| n.trim_start_matches(['@', '+']) != bare);
                            buf.nicks.push(format!("+{bare}"));
                        }
                    }
                    "-v" => {
                        let was_op = buf.nicks.iter().any(|n| n == &format!("@{bare}"));
                        if !was_op {
                            buf.nicks
                                .retain(|n| n.trim_start_matches(['@', '+']) != bare);
                            buf.nicks.push(bare.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        Event::Kicked {
            channel,
            nick,
            by,
            reason,
        } => {
            // Case-insensitive nick comparison (IRC nicks are case-insensitive)
            if nick.to_lowercase() == app.nick.to_lowercase() {
                // WE were kicked — show message and leave the channel
                app.buffer_mut(&channel)
                    .push_system(&format!("You were kicked by {by} ({reason})"));
                app.status_msg(&format!("Kicked from {channel} by {by} ({reason})"));
                // Remove the channel buffer so we stop showing it
                app.remove_buffer(&channel);
            } else {
                // Someone else was kicked — just remove them from nick list
                let msg = format!("{nick} was kicked by {by} ({reason})");
                let buf = app.buffer_mut(&channel);
                buf.nicks.retain(|n| {
                    let bare = n.trim_start_matches(['@', '+']);
                    bare.to_lowercase() != nick.to_lowercase()
                });
                buf.push_system(&msg);
            }
        }
        Event::Invited { channel, by } => {
            app.status_msg(&format!(
                "{by} invited you to {channel}. Type /join {channel}"
            ));
        }
        Event::TopicChanged {
            channel,
            topic,
            set_by,
        } => {
            let buf = app.buffer_mut(&channel);
            buf.topic = Some(topic.clone());
            match set_by {
                Some(who) => buf.push_system(&format!("{who} set topic: {topic}")),
                None => buf.push_system(&format!("Topic: {topic}")),
            }
        }
        Event::Names { channel, nicks } => {
            let buf = app.buffer_mut(&channel);
            // Accumulate nicks from multiple 353 replies (server may split across lines)
            // A new NAMES list starts fresh only when the first entry isn't already present
            if nicks.is_empty() {
                // Empty 353 — server sent no nicks (shouldn't happen, but handle gracefully)
            } else if buf.names_pending {
                // Continuation of an existing NAMES batch
                buf.nicks.extend(nicks.clone());
            } else {
                // Start of a new NAMES reply — replace
                buf.nicks = nicks.clone();
                buf.names_pending = true;
            }
        }
        Event::NamesEnd { channel } => {
            let buf = app.buffer_mut(&channel);
            buf.names_pending = false;
            buf.push_system(&format!("Users: {}", buf.nicks.join(", ")));
        }
        Event::UserQuit { nick, reason } => {
            // Remove from all channel nick lists and show quit message
            let buffers: Vec<String> = app.buffers.keys().cloned().collect();
            for buf_name in buffers {
                let buf = app.buffer_mut(&buf_name);
                let was_in = buf.nicks.iter().any(|n| {
                    let bare = n.trim_start_matches(['@', '+']);
                    bare == nick
                });
                if was_in {
                    buf.nicks.retain(|n| {
                        let bare = n.trim_start_matches(['@', '+']);
                        bare != nick
                    });
                    buf.push_system(&format!("{nick} has quit ({reason})"));
                }
            }
        }
        Event::ServerNotice { text } => {
            // Swallow the failure of a speculative "fetch history on view"
            // (maybe_fetch_history): a DM with a guest peer, or a not-yet-
            // persisted conversation, answers CHATHISTORY with INVALID_TARGET/
            // ACCOUNT_REQUIRED naming that same target. The user didn't ask
            // for history, so surfacing it as an error is just noise. A
            // user-initiated /msgs targets `*`, so its failure still shows.
            let is_speculative_history_fail = {
                let mut t = text.split_whitespace();
                t.next() == Some("CHATHISTORY")
                    && t.next().is_some() // error code
                    && t.next() == Some(app.active_buffer.as_str())
            };
            if is_speculative_history_fail {
                return;
            }
            // Show in the buffer the user is actually looking at — a FAIL (or
            // any server notice) responding to a command run from a channel/DM
            // was invisible when it only ever landed in the status buffer.
            let active = app.active_buffer.clone();
            app.buffer_mut(&active).push_system(&text);
        }
        Event::Disconnected { reason } => {
            app.connection_state = "disconnected".to_string();
            // After a verdict the reason is its sentence, already shown.
            if !std::mem::take(&mut app.sentence_shown) {
                app.status_msg(&format!("Disconnected: {reason}"));
            }
            // Don't quit — reconnection is handled by the main loop, unless
            // the device was signed out. Only ever set here: a /reconnect
            // already scheduled is not cancelled by the old connection's
            // own drop arriving after it.
            if !app.signed_out {
                app.reconnect_pending = true;
            }
        }
        // The TUI prints WHOIS lines as they arrive and has nothing waiting on
        // the answer being complete, so the end of one is not news here.
        Event::WhoisEnd { nick: _ } => {}

        // The key this device signs with is not on the account, and this
        // session may not put it there. Messages keep sending and keep
        // carrying that key; the room hears it once.
        Event::SigningKeyUnpublished => {
            if let Some(line) = app.note_key_unpublished() {
                app.status_msg(line);
            }
        }

        // The TUI passes no key lookup, so no verdict arrives.
        Event::Verdict { .. } => {}

        Event::WhoisReply { nick: _, info } => {
            let buf = app.active_buffer.clone();
            app.buffer_mut(&buf).push_system(&format!("*** {info}"));

            // Fetch Bluesky profile on the "is authenticated as" line (has the DID).
            // We prefer using the DID since it's always present for authenticated users.
            // The handle line (671) comes after, but we don't need to fetch again.
            let actor = if info.contains("is authenticated as") {
                info.split_whitespace()
                    .find(|s| s.starts_with("did:"))
                    .map(|s| s.to_string())
            } else {
                None
            };

            if let Some(actor) = actor {
                let bg_tx = app.bg_result_tx.clone();
                let buf_clone = buf.clone();
                let avatar_cache = app.image_cache.clone();
                tokio::spawn(async move {
                    if let Ok(profile) = freeq_sdk::pds::fetch_profile(&actor).await {
                        let avatar_url = profile.avatar.clone();
                        if let Some(ref url) = avatar_url {
                            fetch_image_if_needed_direct(&avatar_cache, url);
                        }
                        let lines = profile.format_lines();
                        let _ = bg_tx
                            .send(crate::app::BgResult::ProfileLines(
                                buf_clone, lines, avatar_url,
                            ))
                            .await;
                    }
                });
            }
        }
        // An agent's structured presence. The TUI has no participant strip to
        // hang it off, so it is not drawn per-event — rendering "still
        // working" every heartbeat would bury the conversation it is supposed
        // to annotate. Dropped deliberately, not by omission; the roster and
        // the task's own lifecycle events already carry this for a reader.
        // It does mark the nick as an agent, for the nick list.
        Event::Presence { nick, .. } => {
            app.agents.insert(nick.to_lowercase());
        }
        // Which members are agents: the nick list marks them.
        Event::ActorClasses { classes, .. } => {
            for (nick, _) in classes {
                app.agents.insert(nick.to_lowercase());
            }
        }
        Event::AwayChanged { nick, away_msg } => {
            let key = nick.to_lowercase();
            let agent = away_msg
                .as_deref()
                .and_then(agent_status::AgentStatus::parse);
            let msg = match (&away_msg, agent) {
                // An agent's AWAY is its work status, refreshed every ~45s
                // with a new elapsed time. Print it decoded, and only when
                // what it is doing changed: raw, every refresh, it was a
                // wall of "away: executing: project=… doing=…+·+0s".
                (_, Some(status)) => {
                    app.agents.insert(key.clone());
                    let line = status.describe();
                    if app.agent_doing.get(&key) == Some(&line) {
                        return;
                    }
                    app.agent_doing.insert(key, line.clone());
                    format!("{nick} {line}")
                }
                // An agent back from work is just idle again: not news.
                (None, None) if app.agents.contains(&key) => {
                    app.agent_doing.remove(&key);
                    return;
                }
                (Some(reason), None) => format!("{nick} is now away: {reason}"),
                (None, None) => format!("{nick} is no longer away"),
            };
            // Show in all shared buffers (channels where this nick might be)
            let buf_names: Vec<String> = app
                .buffers
                .keys()
                .filter(|name| *name != "status")
                .filter(|name| {
                    app.buffers
                        .get(*name)
                        .map(|b| {
                            b.nicks
                                .iter()
                                .any(|m| m.trim_start_matches(&['@', '+', '%'][..]) == nick)
                        })
                        .unwrap_or(false)
                })
                .cloned()
                .collect();
            for name in buf_names {
                app.buffer_mut(&name).push_system(&msg);
            }
        }
        Event::NickChanged { old_nick, new_nick } => {
            app.did_rename(&old_nick, &new_nick);
            let msg = format!("{old_nick} is now known as {new_nick}");
            for (name, buf) in app.buffers.iter_mut() {
                if name == "status" {
                    continue;
                }
                let mut updated = false;
                for n in &mut buf.nicks {
                    let bare = n.trim_start_matches(&['@', '+', '%'][..]);
                    if bare.eq_ignore_ascii_case(&old_nick) {
                        let prefix = n
                            .chars()
                            .next()
                            .filter(|c| *c == '@' || *c == '+' || *c == '%')
                            .map(|c| c.to_string())
                            .unwrap_or_default();
                        *n = format!("{prefix}{new_nick}");
                        updated = true;
                    }
                }
                if updated {
                    buf.push_system(&msg);
                }
            }
        }
        Event::ChatHistoryTarget {
            nick,
            timestamp,
            partner_did,
        } => {
            if let Some(ref did) = partner_did {
                app.record_member_did(&nick, did);
            }
            let ts_display = timestamp.as_deref().unwrap_or("?");
            app.buffer_mut("status")
                .push_system(&format!("  DM: {nick}  (last: {ts_display})"));
        }
        Event::RawLine(ref line) => {
            // Stash host part of the prefix on JOIN lines so we can surface
            // hostname cloaks (freeq/plc/xxx, freeq/guest) without changing
            // the SDK Event::Joined signature. RawLine is emitted before the
            // parsed event, so by the time Event::Joined fires the host is
            // already in nick_hosts.
            if let Some((nick, host)) = parse_join_prefix(line) {
                app.remember_nick_host(nick, &host);
            }
            if app.debug_raw {
                app.buffer_mut("status").push_system(&format!("← {line}"));
            }
        }
        Event::ReadMarker { target, timestamp } => {
            let ts = timestamp.as_deref().unwrap_or("*");
            app.status_msg(&format!("Read marker: {target} (up to {ts})"));
        }
    }
}

/// The key id of the server's own signing key, from the public key it
/// publishes. Every signer derives this id the same way, so a signature's kid
/// can be compared against it without holding any key material.
fn server_kid_from_public_key(public_key_b64url: &str) -> Option<String> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(public_key_b64url)
        .ok()?;
    Some(freeq_sdk::sigtag::derive_kid_bytes(&bytes))
}

/// Whether the *sender* signed this message, and the account the document
/// binds it to.
///
/// The signature tag alone does not answer the first question: a server signs
/// on behalf of clients that can't, under its own key and in the same tag. All
/// three conditions have to hold before the marker is earned:
///
/// - the signature names a key id (an older server's is bare base64),
/// - that key id is none of our server's keys, current or retired, and
/// - the message did not come from another server.
///
/// The last one is why the first two are not enough. A relayed message was
/// signed under a key that is not ours either way — by its sender, or by its
/// origin server on their behalf — and nothing on the wire separates those, so
/// a relayed message is never marked. Everything unmarked here is still
/// answerable by `/verify`, which asks a server that holds the keys.
///
/// A kid the set does not list may be a key the server rotated to since the
/// set was fetched. Its first sighting asks for the set again (the third
/// value) and decides nothing; it is the sender's only once that answer is
/// back without it. An empty set, not yet fetched or published empty,
/// decides nothing and asks nothing.
fn signature_of(
    tags: &std::collections::HashMap<String, String>,
    server_kids: &HashSet<String>,
    refetched: &HashSet<String>,
    refetch_pending: &mut HashSet<String>,
) -> (bool, Option<String>, bool) {
    let relayed = tags.contains_key("+freeq.at/origin");
    let kid = tags.get(freeq_sdk::sigtag::SIG_TAG).and_then(|sig| {
        let mut parts = sig.splitn(3, ':');
        match (parts.next(), parts.next(), parts.next()) {
            (Some("ed25519"), Some(kid), Some(_)) => Some(kid),
            _ => None,
        }
    });
    let (by_sender, refetch) = match kid {
        Some(kid) if !relayed && !server_kids.is_empty() && !server_kids.contains(kid) => {
            if refetched.contains(kid) {
                (true, false)
            } else {
                (false, refetch_pending.insert(kid.to_string()))
            }
        }
        _ => (false, false),
    };
    (by_sender, tags.get("account").cloned(), refetch)
}

/// Where the connected server answers HTTP. Anything public is https on the
/// default port; a loopback server is a local build serving its web API in the
/// clear on the port it defaults to.
fn verify_api_base(server_addr: &str) -> String {
    let host = server_host(server_addr);
    if matches!(host, "localhost" | "127.0.0.1" | "::1") {
        format!("http://{host}:8080")
    } else {
        format!("https://{host}")
    }
}

/// The host of the connected server's address, without its port.
fn server_host(server_addr: &str) -> &str {
    server_addr.rsplit_once(':').map_or(server_addr, |(h, _)| h)
}

/// The DID the server publishes its key set under, from its
/// `/api/v1/signing-key` answer. Only a did:web made of characters a DID may
/// hold is used, since it becomes part of a URL.
fn server_did_from_signing_key(body: &serde_json::Value) -> Option<String> {
    let did = body.get("did")?.as_str()?;
    let name = did.strip_prefix("did:web:")?;
    let usable = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '%'));
    usable.then(|| did.to_string())
}

/// Where the connected server serves the key set of `did`.
fn key_set_url(server_addr: &str, did: &str) -> String {
    format!("{}/api/v1/signing-keys/{did}", verify_api_base(server_addr))
}

/// Every kid in a published key set (`/api/v1/signing-keys/{did}`): each
/// listed key's `kid`, and the current `public_key`'s, which a server that
/// predates the list still publishes.
fn server_kids_from_key_set(body: &serde_json::Value) -> HashSet<String> {
    let mut kids: HashSet<String> = body
        .get("keys")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|k| k.get("kid").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    if let Some(kid) = body
        .get("public_key")
        .and_then(|v| v.as_str())
        .and_then(server_kid_from_public_key)
    {
        kids.insert(kid);
    }
    kids
}

/// Render the server's answer about one event as a line a person can read.
///
/// The answer is a sentence, never the protocol tokens it was derived from:
/// `verdict` and `verified_by` are wire vocabulary and mean nothing to a
/// reader. What they have to come away with is who vouches — a message the
/// sender's own device signed is a claim they cannot later disown, while one
/// the server signed is only the server vouching for what it received. Any
/// pair this build doesn't recognise reads as a check that didn't happen,
/// because printing the token back would say less than nothing.
fn format_verify_verdict(body: &serde_json::Value) -> String {
    let Some(verification) = body.get("verification") else {
        return "Verify: the server returned no verdict for that id".to_string();
    };
    let verdict = verification
        .get("verdict")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let by = verification
        .get("verified_by")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let vouches = match (verdict, by) {
        ("valid", "client-session-key") => "the sender's device signed it",
        ("valid", _) => "the server signed it, not the sender",
        ("invalid", _) => "the signature doesn't check out",
        (_, "unsigned") => "nothing was signed",
        _ => "couldn't be checked here",
    };

    // A mutation's id resolves to the act. There is no body to show, by
    // design: the log keeps facts about what was done, never content.
    if let Some(kind) = body.get("kind").and_then(|v| v.as_str()) {
        let subject = body
            .get("subject")
            .and_then(|v| v.as_str())
            .unwrap_or("(none)");
        let emoji = body
            .get("emoji")
            .and_then(|v| v.as_str())
            .map(|e| format!(" {e}"))
            .unwrap_or_default();
        let actor = body
            .get("actor_did")
            .and_then(|v| v.as_str())
            .unwrap_or("(unknown)");
        return format!("Verify: {kind}{emoji} on {subject} by {actor} — {vouches}");
    }

    let signer = body
        .get("sender_did")
        .and_then(|v| v.as_str())
        .map(|d| format!(" — {d}"))
        .unwrap_or_default();
    format!("Verify: {vouches}{signer}")
}

/// Learn every key id the connected server has signed with, current and
/// retired, in the background: its `/api/v1/signing-key` answer names the DID
/// its key set is published under, and the set is read from there.
///
/// Until it lands, no message is marked as signed: telling the sender's
/// signature from the server's requires knowing which keys are the server's,
/// and a marker that might mean either says nothing worth saying.
fn fetch_server_signing_kids(app: &App) {
    let server_addr = app.server_addr.clone();
    let tx = app.bg_result_tx.clone();
    tokio::spawn(async move {
        let key_url = format!("{}/api/v1/signing-key", verify_api_base(&server_addr));
        let Some(did) = fetch_json(&key_url)
            .await
            .ok()
            .as_ref()
            .and_then(server_did_from_signing_key)
        else {
            tracing::debug!(
                key_url,
                "the server names no DID for its keys — nothing gets marked"
            );
            return;
        };
        let url = key_set_url(&server_addr, &did);
        let Ok(body) = fetch_json(&url).await else {
            tracing::debug!(url, "no server key set published — nothing gets marked");
            return;
        };
        let kids = server_kids_from_key_set(&body);
        let _ = tx.send(crate::app::BgResult::ServerSigningKids(kids)).await;
    });
}

/// What the verify endpoint said about one event id.
enum VerifyAnswer {
    /// The event is on file; this is the verdict document for it.
    OnFile(serde_json::Value),
    /// The server has nothing filed under that id. An answer, not a failure:
    /// it can only speak for what it stored, and it stores nothing for a
    /// conversation it cannot key by DID — a DM with a guest, say.
    NotOnFile,
}

/// Read a non-success status from the verify endpoint. Only "not found" is an
/// answer; everything else is a lookup that broke, and the reader needs to
/// tell those apart — one is worth trying again and the other never will be.
fn answer_for_error_status(status: u16) -> Result<VerifyAnswer> {
    match status {
        404 => Ok(VerifyAnswer::NotOnFile),
        other => anyhow::bail!("server answered {other}"),
    }
}

/// The line an answer prints.
fn verify_answer_line(answer: &VerifyAnswer) -> String {
    match answer {
        VerifyAnswer::OnFile(body) => format_verify_verdict(body),
        VerifyAnswer::NotOnFile => "Verify: the server has no record of this message".to_string(),
    }
}

/// GET a JSON document from the connected server.
async fn fetch_json(url: &str) -> Result<serde_json::Value> {
    let resp = reqwest::Client::new()
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("server answered {}", status.as_u16());
    }
    Ok(resp.json().await?)
}

/// Ask the connected server for its verdict on one event id.
async fn fetch_verdict(url: &str) -> Result<VerifyAnswer> {
    let resp = reqwest::Client::new()
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await?;
    if !resp.status().is_success() {
        return answer_for_error_status(resp.status().as_u16());
    }
    Ok(VerifyAnswer::OnFile(resp.json().await?))
}

/// How long a first DM waits for the server to name its peer before going out
/// unsigned. A WHOIS round trip is milliseconds on a live connection; this is
/// the ceiling for the case where no answer is coming at all.
const DM_IDENTIFY_WAIT: Duration = Duration::from_secs(2);

/// Wrap text as a CTCP ACTION — what `/me` puts on the wire.
fn ctcp_action(text: &str) -> String {
    format!("\x01ACTION {text}\x01")
}

/// Send a DM, holding the first one to a peer we cannot yet name.
///
/// A signature over a DM binds the pair of DIDs, so a peer known only by nick
/// has no venue any verifier could rebuild and the message goes out unsigned.
/// The server can answer who they are in one round trip, so a first DM waits
/// that long rather than losing its signature for the life of the session.
///
/// A peer with no DID — a guest — is the normal unsigned case: the wait
/// expires, the message goes to the bare nick, and we don't ask again.
/// Channels never wait; they are their own venue.
async fn send_dm(
    app: &mut App,
    handle: &client::ClientHandle,
    target: &str,
    text: &str,
) -> Result<()> {
    let is_channel = target.starts_with('#') || target.starts_with('&');
    if is_channel || handle.identified_dm_peer(target).is_some() {
        handle.privmsg(target, text).await?;
        return Ok(());
    }
    // Already waiting on this peer: queue behind it, or a later message
    // would overtake an earlier one on the wire.
    if app.dm_is_held(target) {
        app.hold_dm(target, text, Instant::now() + DM_IDENTIFY_WAIT);
        return Ok(());
    }
    if !app.first_dm_probe(target) {
        // We asked once and they have no DID to give. Don't ask again.
        handle.privmsg(target, text).await?;
        return Ok(());
    }
    handle.raw(&format!("WHOIS {target}")).await?;
    app.hold_dm(target, text, Instant::now() + DM_IDENTIFY_WAIT);
    Ok(())
}

/// Release DMs whose peer the server has now named, and those whose wait ran
/// out. Called every loop pass, so an answer landing this tick sends this tick.
async fn flush_pending_dms(app: &mut App, handle: &client::ClientHandle) {
    if app.pending_dms.is_empty() {
        return;
    }
    let ready = app.ready_dms(Instant::now(), |t| handle.identified_dm_peer(t).is_some());
    for (target, text) in ready {
        if let Err(e) = handle.privmsg(&target, &text).await {
            app.status_msg(&format!("Failed to send to {target}: {e}"));
        }
    }
}

async fn process_input(app: &mut App, handle: &client::ClientHandle, input: &str) -> Result<()> {
    if input.starts_with('/') {
        let parts: Vec<&str> = input.splitn(2, ' ').collect();
        let cmd = parts[0].to_lowercase();
        let arg = parts.get(1).copied().unwrap_or("");

        match cmd.as_str() {
            "/join" | "/j" => {
                if !arg.is_empty() {
                    handle.join(arg).await?;
                } else {
                    app.status_msg("Usage: /join #channel");
                }
            }
            "/part" | "/leave" => {
                let channel = if arg.is_empty() {
                    app.active_buffer.clone()
                } else {
                    arg.to_string()
                };
                if channel.starts_with('#') || channel.starts_with('&') {
                    handle.raw(&format!("PART {channel}")).await?;
                } else {
                    app.status_msg("Not in a channel");
                }
            }
            "/search" | "/find" => {
                let target = app.active_buffer.clone();
                if arg.trim().is_empty() {
                    app.status_msg("Usage: /search <text>");
                } else {
                    let needle = arg.trim().to_lowercase();
                    let matches: Vec<(String, String, String)> = app
                        .buffers
                        .get(&crate::app::buffer_key(&target))
                        .map(|buf| {
                            buf.messages
                                .iter()
                                .filter(|line| {
                                    !line.is_system
                                        && !line.is_deleted
                                        && line.text.to_lowercase().contains(&needle)
                                })
                                .rev()
                                .take(20)
                                .map(|line| {
                                    (line.timestamp.clone(), line.from.clone(), line.text.clone())
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if matches.is_empty() {
                        app.status_msg(&format!("No matches for {:?}", arg.trim()));
                    } else {
                        app.status_msg(&format!(
                            "── {} match(es) for {:?} (newest first) ──",
                            matches.len(),
                            arg.trim()
                        ));
                        for (ts, from, text) in matches.iter().rev() {
                            let trimmed: String = text.chars().take(120).collect();
                            let ellipsis = if text.chars().count() > 120 {
                                "…"
                            } else {
                                ""
                            };
                            app.status_msg(&format!("  {ts} <{from}> {trimmed}{ellipsis}"));
                        }
                    }
                }
            }
            "/pin" => {
                let target = app.active_buffer.clone();
                if !target.starts_with('#') && !target.starts_with('&') {
                    app.status_msg("/pin only works in channels");
                } else {
                    let target_msgid = {
                        let buf = app.buffers.get(&crate::app::buffer_key(&target));
                        let trimmed = arg.trim();
                        if !trimmed.is_empty()
                            && buf.is_some_and(|b| b.find_by_msgid(trimmed).is_some())
                        {
                            Some(trimmed.to_string())
                        } else if trimmed.is_empty() {
                            buf.and_then(|b| b.recent_msgid()).map(|s| s.to_string())
                        } else {
                            None
                        }
                    };
                    match target_msgid {
                        None if !arg.trim().is_empty() => {
                            app.status_msg("Unknown msgid in this buffer")
                        }
                        None => app.status_msg("No message to pin in this buffer"),
                        Some(id) => {
                            handle.pin(&target, &id).await?;
                            // Server NOTICE will update the pin set on echo.
                        }
                    }
                }
            }
            "/unpin" => {
                let target = app.active_buffer.clone();
                if !target.starts_with('#') && !target.starts_with('&') {
                    app.status_msg("/unpin only works in channels");
                } else if arg.trim().is_empty() {
                    app.status_msg("Usage: /unpin <msgid>");
                } else {
                    handle.unpin(&target, arg.trim()).await?;
                }
            }
            "/pins" => {
                let target = app.active_buffer.clone();
                if !target.starts_with('#') && !target.starts_with('&') {
                    app.status_msg("/pins only works in channels");
                } else {
                    handle.raw(&format!("PINS {target}")).await?;
                }
            }
            "/reply" | "/re" => {
                let target = app.active_buffer.clone();
                if target == "status" {
                    app.status_msg("Not in a channel or DM");
                } else if arg.is_empty() {
                    app.status_msg("Usage: /reply [<msgid>] <text>");
                } else {
                    // Disambiguate "<msgid> <text>" vs "<text>" by checking
                    // whether the first token matches a known msgid.
                    let (target_msgid, reply_text) = {
                        let buf = app.buffers.get(&crate::app::buffer_key(&target));
                        let parts: Vec<&str> = arg.splitn(2, ' ').collect();
                        let first = parts[0];
                        let rest = parts.get(1).copied().unwrap_or("");
                        if !rest.is_empty() && buf.is_some_and(|b| b.find_by_msgid(first).is_some())
                        {
                            (Some(first.to_string()), rest.to_string())
                        } else {
                            let parent = buf.and_then(|b| b.recent_msgid()).map(|s| s.to_string());
                            (parent, arg.to_string())
                        }
                    };
                    match target_msgid {
                        None => app.status_msg("No message to reply to in this buffer"),
                        Some(id) => {
                            handle.reply(&target, &id, &reply_text).await?;
                            // echo-message returns the new line; the +reply tag
                            // populates reply_to so the indicator renders.
                        }
                    }
                }
            }
            "/verify" => {
                // Ask the server what it can prove about one event: a message
                // id, or the id of a delete or a reaction. The client checks
                // nothing itself — the point is the server's answer, which
                // anyone else can fetch and compare.
                let target = app.active_buffer.clone();
                let id = if arg.trim().is_empty() {
                    app.buffers
                        .get(&crate::app::buffer_key(&target))
                        .and_then(|b| b.recent_msgid())
                        .map(|s| s.to_string())
                } else {
                    Some(arg.trim().to_string())
                };
                match id.filter(|id| crate::app::is_valid_msgid(id)) {
                    None if !arg.trim().is_empty() => app.status_msg("Not a usable message id"),
                    None => app.status_msg("No message to verify in this buffer"),
                    Some(id) => {
                        let url =
                            format!("{}/api/v1/verify/{id}", verify_api_base(&app.server_addr));
                        let claimed = app
                            .buffers
                            .get(&crate::app::buffer_key(&target))
                            .and_then(|b| b.find_by_msgid(&id))
                            .and_then(|l| l.account.clone());
                        app.buffer_mut(&target)
                            .push_system(&format!("Verifying {id}..."));
                        let buf = target.clone();
                        let tx = app.bg_result_tx.clone();
                        tokio::spawn(async move {
                            let mut lines = match fetch_verdict(&url).await {
                                Ok(answer) => vec![verify_answer_line(&answer)],
                                Err(e) => vec![format!("Verify failed: {e}")],
                            };
                            // The account the line claimed locally against the
                            // signer the server checked: they should agree, and
                            // a disagreement is exactly what verifying is for.
                            if let Some(claimed) = claimed {
                                lines.push(format!("  this client saw it as {claimed}"));
                            }
                            let _ = tx.send(crate::app::BgResult::VerifyLines(buf, lines)).await;
                        });
                    }
                }
            }
            "/edit" | "/e" => {
                let target = app.active_buffer.clone();
                if target == "status" {
                    app.status_msg("Not in a channel or DM");
                } else if arg.is_empty() {
                    app.status_msg("Usage: /edit [<msgid>] <new text>");
                } else {
                    // Two forms: "/edit <msgid> <text>" or "/edit <text>".
                    // Disambiguate by checking whether the first token matches
                    // a known msgid in the active buffer; if not, treat the
                    // whole arg as the new text targeting our most recent.
                    let (target_msgid, new_text) = {
                        let buf = app.buffers.get(&crate::app::buffer_key(&target));
                        let parts: Vec<&str> = arg.splitn(2, ' ').collect();
                        let first = parts[0];
                        let rest = parts.get(1).copied().unwrap_or("");
                        if !rest.is_empty() && buf.is_some_and(|b| b.find_by_msgid(first).is_some())
                        {
                            (Some(first.to_string()), rest.to_string())
                        } else {
                            let own = buf
                                .and_then(|b| b.recent_own_msgid(&app.nick))
                                .map(|s| s.to_string());
                            (own, arg.to_string())
                        }
                    };
                    match target_msgid {
                        None => app.status_msg("No own message to edit in this buffer"),
                        Some(id) => {
                            // Optimistic local apply — the echo runs apply_edit
                            // again with the same content, which is idempotent.
                            let nick = app.nick.clone();
                            app.apply_edit(&nick, None, &target, &id, None, &new_text);
                            handle.edit_message(&target, &id, &new_text).await?;
                        }
                    }
                }
            }
            "/delete" | "/del" => {
                let target = app.active_buffer.clone();
                if target == "status" {
                    app.status_msg("Not in a channel or DM");
                } else {
                    let target_msgid = {
                        let buf = app.buffers.get(&crate::app::buffer_key(&target));
                        let trimmed = arg.trim();
                        if !trimmed.is_empty()
                            && buf.is_some_and(|b| b.find_by_msgid(trimmed).is_some())
                        {
                            Some(trimmed.to_string())
                        } else if trimmed.is_empty() {
                            buf.and_then(|b| b.recent_own_msgid(&app.nick))
                                .map(|s| s.to_string())
                        } else {
                            None
                        }
                    };
                    match target_msgid {
                        None if !arg.trim().is_empty() => {
                            app.status_msg("Unknown msgid in this buffer")
                        }
                        None => app.status_msg("No own message to delete in this buffer"),
                        Some(id) => {
                            // Optimistic local apply — echo re-applies idempotently.
                            let nick = app.nick.clone();
                            app.apply_delete(&nick, None, &target, &id);
                            handle.delete_message(&target, &id).await?;
                        }
                    }
                }
            }
            "/react" | "/r" => {
                if arg.is_empty() {
                    app.status_msg("Usage: /react <emoji>");
                } else {
                    let target = app.active_buffer.clone();
                    if target != "status" {
                        let target_msgid = app
                            .buffers
                            .get(&crate::app::buffer_key(&target))
                            .and_then(|b| b.recent_msgid())
                            .map(|s| s.to_string());
                        if target_msgid.is_none() {
                            app.status_msg("No message to react to in this buffer");
                        } else {
                            let emoji = arg.trim().to_string();
                            // Record it locally as well as sending it: the
                            // echo re-adds the same entry idempotently, and
                            // without this `/unreact` couldn't find its own
                            // reaction on a server that never echoed.
                            if let Some(ref id) = target_msgid {
                                let nick = app.nick.clone();
                                app.buffer_mut(&target).add_reaction(id, &nick, &emoji);
                            }
                            let reaction = freeq_sdk::media::Reaction {
                                emoji,
                                msgid: target_msgid,
                            };
                            handle.send_reaction(&target, &reaction).await?;
                            // echo-message will deliver the reaction back to us
                        }
                    }
                }
            }
            "/unreact" | "/unr" => {
                if arg.is_empty() {
                    app.status_msg("Usage: /unreact <emoji>");
                } else {
                    let target = app.active_buffer.clone();
                    if target != "status" {
                        let emoji = arg.trim().to_string();
                        let nick = app.nick.clone();
                        let target_msgid = app
                            .buffers
                            .get(&crate::app::buffer_key(&target))
                            .and_then(|b| b.recent_reacted_msgid(&nick, &emoji))
                            .map(|s| s.to_string());
                        match target_msgid {
                            None => app.status_msg(&format!(
                                "No {emoji} reaction of yours in this buffer"
                            )),
                            Some(id) => {
                                // Optimistic — the echoed removal re-applies
                                // it, which the ledger treats as a no-op.
                                app.buffer_mut(&target).remove_reaction(&id, &nick, &emoji);
                                handle.unreact(&target, &emoji, &id).await?;
                            }
                        }
                    }
                }
            }
            "/preview" => {
                if arg.is_empty() {
                    app.status_msg("Usage: /preview <url>");
                } else {
                    let target = app.active_buffer.clone();
                    let url = arg.trim().to_string();
                    let handle_clone = handle.clone();
                    let buf = target.clone();
                    app.buffer_mut(&buf)
                        .push_system(&format!("Fetching preview for {url}..."));
                    tokio::spawn(async move {
                        match freeq_sdk::media::fetch_link_preview(&url).await {
                            Ok(preview) => {
                                let _ = handle_clone.send_link_preview(&buf, &preview).await;
                            }
                            Err(e) => {
                                tracing::warn!("Link preview failed for {url}: {e}");
                            }
                        }
                    });
                }
            }
            "/me" => {
                if !arg.is_empty() {
                    let target = app.active_buffer.clone();
                    if target != "status" {
                        // Through the same path as a plain send: an action in
                        // a DM is a message like any other, and signing it
                        // needs the peer named just the same.
                        let action = ctcp_action(arg);
                        send_dm(app, handle, &target, &action).await?;
                        // echo-message is negotiated; the server echoes our
                        // ACTION back as Event::Message which renders it via
                        // the CTCP branch. No optimistic local push, or we'd
                        // duplicate the line.
                    }
                }
            }
            "/msg" => {
                let msg_parts: Vec<&str> = arg.splitn(2, ' ').collect();
                if msg_parts.len() == 2 {
                    send_dm(app, handle, msg_parts[0], msg_parts[1]).await?;
                } else {
                    app.status_msg("Usage: /msg <target> <message>");
                }
            }
            "/mode" => {
                if !arg.is_empty() {
                    let channel = app.active_buffer.clone();
                    if channel != "status" {
                        handle.raw(&format!("MODE {channel} {arg}")).await?;
                    } else {
                        app.status_msg("Usage: /mode <mode> [nick] (in a channel)");
                    }
                } else {
                    let channel = app.active_buffer.clone();
                    if channel != "status" {
                        handle.raw(&format!("MODE {channel}")).await?;
                    } else {
                        app.status_msg("Usage: /mode [+o|-o|+v|-v|+t|-t] [nick]");
                    }
                }
            }
            "/op" => {
                if !arg.is_empty() {
                    let channel = app.active_buffer.clone();
                    if channel != "status" {
                        handle.raw(&format!("MODE {channel} +o {arg}")).await?;
                    }
                } else {
                    app.status_msg("Usage: /op <nick>");
                }
            }
            "/deop" => {
                if !arg.is_empty() {
                    let channel = app.active_buffer.clone();
                    if channel != "status" {
                        handle.raw(&format!("MODE {channel} -o {arg}")).await?;
                    }
                } else {
                    app.status_msg("Usage: /deop <nick>");
                }
            }
            "/voice" => {
                if !arg.is_empty() {
                    let channel = app.active_buffer.clone();
                    if channel != "status" {
                        handle.raw(&format!("MODE {channel} +v {arg}")).await?;
                    }
                } else {
                    app.status_msg("Usage: /voice <nick>");
                }
            }
            "/ban" => {
                let channel = app.active_buffer.clone();
                if channel == "status" {
                    app.status_msg("Usage: /ban <mask|did> (in a channel)");
                } else if arg.is_empty() {
                    // List bans
                    handle.raw(&format!("MODE {channel} +b")).await?;
                } else {
                    handle.raw(&format!("MODE {channel} +b {arg}")).await?;
                }
            }
            "/unban" => {
                if !arg.is_empty() {
                    let channel = app.active_buffer.clone();
                    if channel != "status" {
                        handle.raw(&format!("MODE {channel} -b {arg}")).await?;
                    }
                } else {
                    app.status_msg("Usage: /unban <mask|did>");
                }
            }
            "/invite" => {
                if !arg.is_empty() {
                    let channel = app.active_buffer.clone();
                    if channel != "status" {
                        handle.raw(&format!("INVITE {arg} {channel}")).await?;
                    }
                } else {
                    app.status_msg("Usage: /invite <nick>");
                }
            }
            "/kick" | "/k" => {
                if !arg.is_empty() {
                    let channel = app.active_buffer.clone();
                    if channel != "status" {
                        // /kick nick [reason]
                        let parts: Vec<&str> = arg.splitn(2, ' ').collect();
                        let target = parts[0];
                        let reason = parts.get(1).unwrap_or(&"Kicked");
                        handle
                            .raw(&format!("KICK {channel} {target} :{reason}"))
                            .await?;
                    }
                } else {
                    app.status_msg("Usage: /kick <nick> [reason]");
                }
            }
            "/topic" | "/t" => {
                if arg.is_empty() {
                    // Query topic
                    let channel = app.active_buffer.clone();
                    if channel != "status" {
                        handle.raw(&format!("TOPIC {channel}")).await?;
                    } else {
                        app.status_msg("Usage: /topic [text] (in a channel)");
                    }
                } else {
                    // Set topic
                    let channel = app.active_buffer.clone();
                    if channel != "status" {
                        handle.raw(&format!("TOPIC {channel} :{arg}")).await?;
                    } else {
                        app.status_msg("Usage: /topic [text] (in a channel)");
                    }
                }
            }
            "/whois" => {
                if !arg.is_empty() {
                    handle.raw(&format!("WHOIS {arg}")).await?;
                } else {
                    app.status_msg("Usage: /whois <nick>");
                }
            }
            "/media" | "/img" | "/upload" | "/crosspost" => {
                let cross_post = cmd == "/crosspost";
                if arg.is_empty() {
                    app.status_msg("Usage: /media <file path> [alt text]");
                    if cross_post {
                        app.status_msg("  /crosspost also shares to your Bluesky feed");
                    }
                } else {
                    let target = app.active_buffer.clone();
                    if target == "status" {
                        app.status_msg("Switch to a channel or PM first.");
                    } else {
                        // Parse: /media [--post] path [alt text]
                        // --post flag cross-posts to Bluesky feed
                        // Path can be quoted: /media "my file.jpg" alt text here
                        let (effective_arg, cross_post) =
                            if let Some(rest) = arg.strip_prefix("--post ") {
                                (rest, true)
                            } else {
                                (arg, cross_post)
                            };
                        let (path, alt) = if let Some(after_quote) = effective_arg.strip_prefix('"')
                        {
                            if let Some(end) = after_quote.find('"') {
                                let p = &after_quote[..end];
                                let rest = after_quote[end + 1..].trim();
                                (
                                    p.to_string(),
                                    if rest.is_empty() {
                                        None
                                    } else {
                                        Some(rest.to_string())
                                    },
                                )
                            } else {
                                (effective_arg.to_string(), None)
                            }
                        } else {
                            let parts: Vec<&str> = effective_arg.splitn(2, ' ').collect();
                            (parts[0].to_string(), parts.get(1).map(|s| s.to_string()))
                        };

                        upload_and_send_media(
                            app,
                            handle,
                            &target,
                            &path,
                            alt.as_deref(),
                            cross_post,
                        )
                        .await?;
                    }
                }
            }
            "/logout" => {
                // Clear cached OAuth session
                if app.authenticated_did.is_some() {
                    // Find handle from CLI args or use DID
                    let handle_hint = arg.trim();
                    if handle_hint.is_empty() {
                        app.status_msg("Usage: /logout <handle>");
                        app.status_msg("  Clears cached OAuth session for the given handle.");
                    } else {
                        let cache_path = freeq_sdk::oauth::default_session_path(handle_hint);
                        if cache_path.exists() {
                            let _ = std::fs::remove_file(&cache_path);
                            app.status_msg(&format!("Cleared cached session for {handle_hint}."));
                            app.status_msg("Reconnect to re-authenticate.");
                        } else {
                            app.status_msg(&format!("No cached session for {handle_hint}."));
                        }
                    }
                } else {
                    app.status_msg("Not authenticated.");
                }
            }
            "/quit" | "/q" => {
                handle
                    .quit(Some(if arg.is_empty() { "bye" } else { arg }))
                    .await?;
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                app.should_quit = true;
            }
            "/raw" => {
                if !arg.is_empty() {
                    handle.raw(arg).await?;
                }
            }
            "/encrypt" | "/e2ee" => {
                let channel = app.active_buffer.clone();
                if channel == "status" {
                    app.status_msg("Switch to a channel first, then: /encrypt <passphrase>");
                } else if arg.is_empty() {
                    // Check if already encrypted
                    if app.channel_keys.contains_key(&channel) {
                        app.status_msg(&format!(
                            "🔒 Encryption is ON for {channel}. Use /decrypt to disable."
                        ));
                    } else {
                        app.status_msg("Usage: /encrypt <passphrase>");
                        app.status_msg("  Enables E2EE for this channel. All members need the same passphrase.");
                        app.status_msg("  Messages are encrypted client-side — the server only sees ciphertext.");
                    }
                } else {
                    let is_channel = channel.starts_with('#') || channel.starts_with('&');
                    // Channels salt by the shared channel name; DMs need a
                    // symmetric salt (canonical conversation key) so both
                    // peers derive the same key. Refuse a DM we can't key
                    // symmetrically rather than store a one-sided key that
                    // silently produces unreadable messages.
                    let salt = if is_channel {
                        Some(channel.clone())
                    } else {
                        app.dm_e2ee_salt(&channel)
                    };
                    match salt {
                        Some(salt) => {
                            let key = freeq_sdk::e2ee::derive_key(arg, &salt);
                            app.channel_keys.insert(channel.clone(), key);
                            app.buffer_mut(&channel).push_system(
                                "🔒 End-to-end encryption enabled. Messages here are now encrypted."
                            );
                            app.buffer_mut(&channel).push_system(
                                "   The other side must /encrypt with the same passphrase to read them.",
                            );
                            app.buffer_mut(&channel)
                                .push_system("   The server cannot read encrypted messages.");
                        }
                        None => {
                            app.buffer_mut(&channel).push_system(
                                "Can't enable E2EE here: this DM needs both sides DID-authenticated.",
                            );
                            app.buffer_mut(&channel).push_system(
                                "   Exchange a message first so the peer's identity is known, then retry.",
                            );
                        }
                    }
                }
            }
            "/decrypt" | "/noencrypt" => {
                let channel = app.active_buffer.clone();
                if app.channel_keys.remove(&channel).is_some() {
                    app.buffer_mut(&channel).push_system(
                        "🔓 Encryption disabled for this channel. Messages will be sent in plaintext."
                    );
                } else {
                    app.status_msg("Encryption is not enabled for this channel.");
                }
            }
            "/p2p" => {
                let p2p_parts: Vec<&str> = arg.splitn(3, ' ').collect();
                let subcmd = p2p_parts.first().copied().unwrap_or("");
                match subcmd {
                    "start" => {
                        if app.p2p_handle.is_some() {
                            app.status_msg("P2P already running.");
                        } else {
                            app.status_msg("Starting P2P endpoint...");
                            match freeq_sdk::p2p::start().await {
                                Ok((p2p_handle, rx)) => {
                                    app.status_msg(&format!(
                                        "✓ P2P ready! Your endpoint ID: {}",
                                        p2p_handle.endpoint_id
                                    ));
                                    app.p2p_handle = Some(p2p_handle);
                                    app.p2p_event_rx = Some(rx);
                                }
                                Err(e) => {
                                    app.status_msg(&format!("✗ P2P failed to start: {e}"));
                                }
                            }
                        }
                    }
                    "connect" if p2p_parts.len() >= 2 => {
                        if let Some(ref h) = app.p2p_handle {
                            let h = h.clone();
                            let peer_id = p2p_parts[1].to_string();
                            app.status_msg(&format!("Connecting to peer {}...", peer_id));
                            tokio::spawn(async move {
                                if let Err(e) = h.connect_peer(&peer_id).await {
                                    tracing::error!("P2P connect error: {e}");
                                }
                            });
                        } else {
                            app.status_msg("P2P not started. Use /p2p start first.");
                        }
                    }
                    "msg" if p2p_parts.len() >= 3 => {
                        if let Some(ref h) = app.p2p_handle {
                            let h = h.clone();
                            let peer_id = p2p_parts[1].to_string();
                            let text = p2p_parts[2].to_string();
                            let short = &peer_id[..8.min(peer_id.len())];
                            let buffer_key = format!("p2p:{short}");
                            let nick = app.nick.clone();
                            app.chat_msg(&buffer_key, &nick, &text);
                            tokio::spawn(async move {
                                if let Err(e) = h.send_message(&peer_id, &text).await {
                                    tracing::error!("P2P send error: {e}");
                                }
                            });
                        } else {
                            app.status_msg("P2P not started. Use /p2p start first.");
                        }
                    }
                    "id" => {
                        if let Some(ref h) = app.p2p_handle {
                            app.status_msg(&format!("Your P2P endpoint ID: {}", h.endpoint_id));
                        } else {
                            app.status_msg("P2P not started. Use /p2p start first.");
                        }
                    }
                    _ => {
                        app.status_msg("P2P commands:");
                        app.status_msg("  /p2p start              - Start P2P endpoint");
                        app.status_msg("  /p2p id                 - Show your endpoint ID");
                        app.status_msg("  /p2p connect <id>       - Connect to a peer");
                        app.status_msg("  /p2p msg <id> <message> - Send a direct message");
                    }
                }
            }
            "/net" | "/stats" => {
                app.show_net_popup = !app.show_net_popup;
            }
            "/debug" => {
                app.debug_raw = !app.debug_raw;
                let state = if app.debug_raw { "ON" } else { "OFF" };
                app.status_msg(&format!(
                    "Debug mode {state} — raw IRC lines will be shown in status buffer"
                ));
            }
            "/joins" => {
                use crate::presence::JoinPartDisplay;
                if arg.is_empty() {
                    app.status_msg(&format!(
                        "Join/part messages: {} — /joins hidden|grouped|all",
                        app.join_part.as_str()
                    ));
                } else if let Some(mode) = JoinPartDisplay::parse(arg) {
                    app.join_part = mode;
                    let mut cfg = config::Config::load();
                    cfg.join_part = Some(mode);
                    cfg.save();
                    app.status_msg(&format!("Join/part messages: {} (saved)", mode.as_str()));
                } else {
                    app.status_msg("Usage: /joins hidden|grouped|all");
                }
            }
            "/help" | "/h" | "/commands" => {
                app.status_msg("── Channel commands ─────────────────────");
                app.status_msg("  /join #channel      Join a channel (/j)");
                app.status_msg("  /part [#channel]    Leave a channel (/leave)");
                app.status_msg("  /topic [text]       View or set channel topic (/t)");
                app.status_msg("  /names              List users in current channel");
                app.status_msg("  /who #channel       Show who's in a channel");
                app.status_msg("  /list               List all channels");
                app.status_msg("  /history [N]        Fetch N messages of history (default 50)");
                app.status_msg("── Messaging ────────────────────────────");
                app.status_msg("  /msg target text    Private message");
                app.status_msg("  /msgs [N]           List DM conversations (default 50)");
                app.status_msg("  /me action          Action message (* nick does something)");
                app.status_msg("  /react emoji        React to most recent message (/r)");
                app.status_msg("  /unreact emoji      Take back that reaction (/unr)");
                app.status_msg(
                    "  /reply [id] text    Reply to most recent (or specific) message (/re)",
                );
                app.status_msg("  /edit [id] text     Edit your last (or a specific) message (/e)");
                app.status_msg(
                    "  /delete [id]        Delete your last (or a specific) message (/del)",
                );
                app.status_msg("  /pin [id]           Pin most recent (or specific) message");
                app.status_msg("  /unpin <id>         Unpin a message by msgid");
                app.status_msg("  /pins               List pinned messages in this channel");
                app.status_msg(
                    "  /verify [id]        Ask the server what it can prove about a message",
                );
                app.status_msg("  /search text        Search messages in current buffer (/find)");
                app.status_msg("  /preview url        Fetch and share a link preview");
                app.status_msg("── Channel moderation ───────────────────");
                app.status_msg("  /op nick            Give ops (@)");
                app.status_msg("  /deop nick          Remove ops");
                app.status_msg("  /voice nick         Give voice (+v)");
                app.status_msg("  /kick nick [why]    Kick user from channel (/k)");
                app.status_msg("  /ban [mask|did]     Ban a user (no args = list bans)");
                app.status_msg("  /unban mask|did     Remove a ban");
                app.status_msg("  /invite nick        Invite user to +i channel");
                app.status_msg("  /mode flags [arg]   Set channel modes:");
                app.status_msg("    +o/−o nick   ops     +v/−v nick   voice");
                app.status_msg("    +t/−t  topic lock    +i/−i  invite-only");
                app.status_msg("    +n/−n  no external   +m/−m  moderated");
                app.status_msg("    +k/−k key    channel key");
                app.status_msg("    +b/−b mask   ban");
                app.status_msg("── Identity & status ────────────────────");
                app.status_msg("  /nick newnick       Change your nick");
                app.status_msg("  /whois nick         Show user info + DID");
                app.status_msg("  /away [message]     Set/clear away status");
                app.status_msg("── Media & encryption ───────────────────");
                app.status_msg("  /media path [alt]   Upload and share a file (/img, /upload)");
                app.status_msg("  /crosspost path     Upload + cross-post to Bluesky");
                app.status_msg("  /encrypt passphrase Enable E2EE for this channel");
                app.status_msg("  /decrypt            Disable E2EE for this channel");
                app.status_msg("── Peer-to-peer ─────────────────────────");
                app.status_msg("  /p2p                Show P2P commands");
                app.status_msg("── Other ────────────────────────────────");
                app.status_msg("  /logout handle      Clear cached OAuth session");
                app.status_msg("  /net                Show/hide network info popup (/stats)");
                app.status_msg("  /debug              Toggle raw IRC line display");
                app.status_msg("  /joins [mode]       Join/part lines: hidden, grouped, all");
                app.status_msg("  /reconnect          Force reconnect to server");
                app.status_msg("  /raw line           Send raw IRC command");
                app.status_msg("  /quit [message]     Disconnect (/q)");
                app.status_msg("── Navigation ───────────────────────────");
                app.status_msg("  /switch [name]    List or switch buffers (/sw)");
                app.status_msg("  /config           Show config + session state");
                app.status_msg("── Keys ─────────────────────────────────");
                app.status_msg("  Tab               Nick-complete (or next buffer if empty)");
                app.status_msg("  Shift-Tab         Previous buffer");
                app.status_msg("  Ctrl-N / Ctrl-P   Switch buffers");
                app.status_msg("  PageUp / PageDown Scroll messages");
                app.status_msg("  Ctrl-C / Ctrl-Q   Quit");
                app.status_msg("── Indicators ───────────────────────────");
                app.status_msg("  Tab bar shows (N) for unread, RED for mentions");
            }
            "/nick" => {
                if !arg.is_empty() {
                    handle.raw(&format!("NICK {arg}")).await?;
                } else {
                    app.status_msg("Usage: /nick <newnick>");
                }
            }
            "/away" => {
                if arg.is_empty() {
                    handle.raw("AWAY").await?;
                } else {
                    handle.raw(&format!("AWAY :{arg}")).await?;
                }
            }
            "/names" => {
                let channel = if arg.is_empty() {
                    app.active_buffer.clone()
                } else {
                    arg.to_string()
                };
                if channel.starts_with('#') || channel.starts_with('&') {
                    handle.raw(&format!("NAMES {channel}")).await?;
                } else {
                    app.status_msg("Usage: /names [#channel]");
                }
            }
            "/who" => {
                if !arg.is_empty() {
                    handle.raw(&format!("WHO {arg}")).await?;
                } else {
                    let channel = app.active_buffer.clone();
                    if channel != "status" {
                        handle.raw(&format!("WHO {channel}")).await?;
                    } else {
                        app.status_msg("Usage: /who <#channel|nick>");
                    }
                }
            }
            "/list" => {
                handle.raw("LIST").await?;
            }
            "/motd" => {
                handle.raw("MOTD").await?;
            }
            "/reconnect" => {
                app.status_msg("Forcing reconnect...");
                // Close the connection this handle has, as the web's reconnect
                // does, or it stays open beside the new one. An error means it
                // has already gone and there is nothing to close.
                let _ = handle.quit(Some("Reconnecting")).await;
                // Now, without resetting the wait the next attempts take.
                app.reconnect_pending = true;
                app.reconnect_at = Some(std::time::Instant::now());
            }
            "/history" => {
                let channel = app.active_buffer.clone();
                if channel == "status" {
                    app.status_msg("Switch to a channel first.");
                } else {
                    let limit = if arg.is_empty() { "50" } else { arg };
                    handle
                        .raw(&format!("CHATHISTORY LATEST {channel} * {limit}"))
                        .await?;
                }
            }
            "/msgs" => {
                let limit = if arg.is_empty() { "50" } else { arg };
                app.status_msg("── DM conversations ────────────────────");
                handle
                    .chathistory_targets(limit.parse().unwrap_or(50))
                    .await?;
            }
            "/config" | "/settings" => {
                let cfg = config::Config::load();
                let session = config::Session::load();
                app.status_msg("── Config (~/.config/freeq/tui.toml) ────");
                app.status_msg(&format!(
                    "  server:  {}",
                    cfg.server
                        .as_deref()
                        .unwrap_or("(default: irc.freeq.at:6697)")
                ));
                app.status_msg(&format!(
                    "  nick:    {}",
                    cfg.nick.as_deref().unwrap_or("(auto)")
                ));
                app.status_msg(&format!(
                    "  handle:  {}",
                    cfg.handle.as_deref().unwrap_or("(none)")
                ));
                app.status_msg(&format!(
                    "  tls:     {}",
                    cfg.tls.map(|b| b.to_string()).unwrap_or("(auto)".into())
                ));
                app.status_msg(&format!("  vi:      {}", cfg.vi.unwrap_or(false)));
                app.status_msg(&format!(
                    "  joins:   {}",
                    cfg.join_part.unwrap_or_default().as_str()
                ));
                let cfg_ch = cfg
                    .channels
                    .as_ref()
                    .map(|v| v.join(", "))
                    .unwrap_or("(none)".into());
                app.status_msg(&format!("  channels: {cfg_ch}"));
                app.status_msg("── Session (~/.config/freeq/session.toml) ─");
                app.status_msg(&format!(
                    "  last server:  {}",
                    session.server.as_deref().unwrap_or("(none)")
                ));
                app.status_msg(&format!(
                    "  last nick:    {}",
                    session.nick.as_deref().unwrap_or("(none)")
                ));
                let ses_ch = if session.channels.is_empty() {
                    "(none)".into()
                } else {
                    session.channels.join(", ")
                };
                app.status_msg(&format!("  channels:     {ses_ch}"));
                app.status_msg("  Tip: use --save-config to persist current CLI args");
                app.status_msg("  Tip: channels are auto-saved on quit");
            }
            "/switch" | "/sw" => {
                if arg.is_empty() {
                    // List all buffers with unread counts
                    let names = app.buffer_names();
                    app.status_msg("── Buffers ──────────────────────────────");
                    for name in &names {
                        let buf = app.buffers.get(name);
                        let unread = buf.map(|b| b.unread).unwrap_or(0);
                        let mention = buf.map(|b| b.has_mention).unwrap_or(false);
                        let marker = if name == &app.active_buffer {
                            " ← active"
                        } else if mention {
                            " ← MENTION"
                        } else if unread > 0 {
                            &format!(" ({unread} unread)")
                        } else {
                            ""
                        };
                        // DID-keyed DMs list as the peer's nick, with the
                        // compacted DID for disambiguation.
                        let label = if freeq_sdk::address::is_did(name) {
                            format!(
                                "{} [{}]",
                                app.display_name(name),
                                crate::app::shorten_did(name)
                            )
                        } else {
                            name.clone()
                        };
                        app.status_msg(&format!("  {label}{marker}"));
                    }
                    app.status_msg("  /switch <name> to switch");
                } else {
                    // Fuzzy match: find buffer whose key or display name
                    // contains the arg (DID-keyed DMs match by nick).
                    let target = arg.to_lowercase();
                    let names = app.buffer_names();
                    // Rank matches so an intent-revealing hit wins over
                    // BTreeMap order: a display-name/key that *starts with*
                    // the fragment beats one that merely contains it. Fixes
                    // `/sw didtest` landing on `#didtest` instead of the
                    // didtestbot DM.
                    let best = names
                        .iter()
                        .filter_map(|n| {
                            let key = n.to_lowercase();
                            let disp = app.display_name(n).to_lowercase();
                            let rank = if disp.starts_with(&target) || key.starts_with(&target) {
                                0
                            } else if disp.contains(&target) || key.contains(&target) {
                                1
                            } else {
                                return None;
                            };
                            Some((rank, n.clone()))
                        })
                        .min_by_key(|(rank, _)| *rank)
                        .map(|(_, n)| n);
                    if let Some(name) = best {
                        app.switch_to(&name);
                    } else if arg.starts_with('#') || arg.starts_with('&') {
                        // Channels have a distinct open step — /join. Don't
                        // conjure one from /switch.
                        app.status_msg(&format!("Not in {arg} — use /join to enter it"));
                    } else {
                        // A DM has no join: switching to it IS opening it.
                        // Key by the peer's DID when known so it lands on the
                        // persisted (DID-keyed) thread; history backfills via
                        // maybe_fetch_history once it's active.
                        let raw = arg.trim();
                        let key = if freeq_sdk::address::is_did(raw) {
                            raw.to_string()
                        } else {
                            app.did_for_nick(raw).unwrap_or_else(|| raw.to_string())
                        };
                        app.buffer_mut(&key);
                        app.switch_to(&key);
                    }
                }
            }
            _ => {
                // Pass unrecognized commands through to the server as raw IRC.
                // e.g. /policy #chan INFO → POLICY #chan INFO
                let raw_cmd = cmd.trim_start_matches('/').to_uppercase();
                let raw = if arg.is_empty() {
                    raw_cmd
                } else {
                    format!("{raw_cmd} {arg}")
                };
                handle.raw(&raw).await?;
            }
        }
    } else {
        let target = app.active_buffer.clone();
        if target == "status" {
            app.status_msg(
                "Cannot send messages to the status buffer. Use /msg or switch to a channel.",
            );
        } else {
            // Encrypt if E2EE is enabled for this channel
            let wire_text = if let Some(key) = app.channel_keys.get(&target) {
                match freeq_sdk::e2ee::encrypt(key, input) {
                    Ok(encrypted) => encrypted,
                    Err(e) => {
                        app.status_msg(&format!("Encryption failed: {e}"));
                        return Ok(());
                    }
                }
            } else {
                input.to_string()
            };
            send_dm(app, handle, &target, &wire_text).await?;
            // echo-message cap is negotiated, so server will echo it back.
            // Don't add locally — that would duplicate the message.
        }
    }

    Ok(())
}

/// Upload a file to PDS and send as a tagged media message.
async fn upload_and_send_media(
    app: &mut App,
    handle: &client::ClientHandle,
    target: &str,
    path: &str,
    alt: Option<&str>,
    cross_post: bool,
) -> Result<()> {
    let uploader = match &app.media_uploader {
        Some(u) => u.clone(),
        None => {
            let msg = "Media upload requires Bluesky authentication (--handle)";
            app.buffer_mut(&app.active_buffer.clone()).push_system(msg);
            return Ok(());
        }
    };

    // Expand ~ in path
    let path: std::path::PathBuf = if path.starts_with("~/") {
        dirs::home_dir()
            .map(|h: std::path::PathBuf| h.join(&path[2..]))
            .unwrap_or_else(|| std::path::PathBuf::from(path))
    } else {
        std::path::PathBuf::from(path)
    };

    if !path.exists() {
        let msg = format!("File not found: {}", path.display());
        app.buffer_mut(&app.active_buffer.clone()).push_system(&msg);
        return Ok(());
    }

    let data = std::fs::read(&path)?;
    let filename = path
        .file_name()
        .and_then(|n: &std::ffi::OsStr| n.to_str())
        .unwrap_or("file");

    // Guess content type from extension
    let content_type = match path
        .extension()
        .and_then(|e: &std::ffi::OsStr| e.to_str())
        .unwrap_or("")
    {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    };

    let buf_name = app.active_buffer.clone();
    app.buffer_mut(&buf_name).push_system(&format!(
        "Uploading {filename} ({})...",
        format_file_size(data.len() as u64)
    ));

    // Channel name for the record (if target is a channel)
    let channel = if target.starts_with('#') {
        Some(target)
    } else {
        None
    };

    match freeq_sdk::media::upload_media_to_pds(
        &uploader.pds_url,
        &uploader.did,
        &uploader.access_token,
        uploader.dpop_key.as_ref(),
        uploader.dpop_nonce.as_deref(),
        content_type,
        &data,
        alt,
        channel,
        cross_post,
    )
    .await
    {
        Ok(result) => {
            let media = freeq_sdk::media::MediaAttachment {
                content_type: content_type.to_string(),
                url: result.url.clone(),
                alt: alt.map(|s| s.to_string()),
                width: None,
                height: None,
                blurhash: None,
                size: Some(result.size),
                filename: Some(filename.to_string()),
            };

            handle.send_media(target, &media).await?;

            // Show in our own buffer
            let _display = format_media_display(&media);
            let img_url = if media.content_type.starts_with("image/") {
                Some(media.url.clone())
            } else {
                None
            };
            if let Some(ref url) = img_url {
                fetch_image_if_needed(&app.image_cache, url);
            }
            // No optimistic local push — echo-message will deliver the
            // media message back through Event::Message which renders it
            // via the media branch. Avoid the duplicate that resulted from
            // pushing locally and then receiving the echo.

            let suffix = if cross_post {
                " (also posted to Bluesky)"
            } else {
                ""
            };
            app.buffer_mut(&buf_name)
                .push_system(&format!("Shared {filename}{suffix}"));
        }
        Err(e) => {
            app.buffer_mut(&buf_name)
                .push_system(&format!("Upload failed: {e}"));
        }
    }

    Ok(())
}

/// Same as fetch_image_if_needed but callable from async contexts with a cloned cache.
fn fetch_image_if_needed_direct(cache: &crate::app::ImageCache, url: &str) {
    fetch_image_if_needed(cache, url);
}

/// Kick off a background fetch for an image URL if not already cached.
fn fetch_image_if_needed(cache: &crate::app::ImageCache, url: &str) {
    // Only fetch from https and known hosts
    if !url.starts_with("https://") {
        return;
    }
    // Extract host from URL for allowlist check
    let host = url
        .strip_prefix("https://")
        .and_then(|s| s.split('/').next())
        .and_then(|s| s.split(':').next())
        .unwrap_or("");
    let allowed = host.ends_with(".bsky.network")
        || host == "cdn.bsky.app"
        || host.ends_with(".bsky.app")
        || host.ends_with("freeq.at");
    if !allowed {
        return;
    }

    let mut guard = cache.lock().unwrap();
    if guard.contains_key(url) {
        return;
    }
    guard.insert(url.to_string(), crate::app::ImageState::Loading);
    drop(guard);

    // Evict old entries before adding new ones
    crate::app::evict_image_cache(cache);

    let cache = cache.clone();
    let url = url.to_string();
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();

        match client.get(&url).send().await {
            Ok(resp) => {
                // Check content-length before downloading
                if let Some(len) = resp.content_length()
                    && len > crate::app::MAX_IMAGE_BYTES as u64
                {
                    cache
                        .lock()
                        .unwrap()
                        .insert(url, crate::app::ImageState::Failed("Too large".into()));
                    return;
                }
                match resp.bytes().await {
                    Ok(bytes) if bytes.len() <= crate::app::MAX_IMAGE_BYTES => {
                        match image::load_from_memory(&bytes) {
                            Ok(img) => {
                                // Downscale large images to save memory
                                let img = if img.width() > 800 || img.height() > 600 {
                                    img.thumbnail(800, 600)
                                } else {
                                    img
                                };
                                cache
                                    .lock()
                                    .unwrap()
                                    .insert(url, crate::app::ImageState::Ready(img));
                            }
                            Err(e) => {
                                cache
                                    .lock()
                                    .unwrap()
                                    .insert(url, crate::app::ImageState::Failed(e.to_string()));
                            }
                        }
                    }
                    Ok(_) => {
                        cache
                            .lock()
                            .unwrap()
                            .insert(url, crate::app::ImageState::Failed("Too large".into()));
                    }
                    Err(e) => {
                        cache
                            .lock()
                            .unwrap()
                            .insert(url, crate::app::ImageState::Failed(e.to_string()));
                    }
                }
            }
            Err(e) => {
                cache
                    .lock()
                    .unwrap()
                    .insert(url, crate::app::ImageState::Failed(e.to_string()));
            }
        }
    });
}

/// Format a media attachment for display in the TUI.
/// Pull (nick, host) from an IRC line whose command is JOIN.
/// Skips IRCv3 message tags (leading `@...`) and matches lines like
/// `:nick!user@host JOIN #channel ...`. Returns None for non-JOIN
/// lines or lines we can't parse.
fn parse_join_prefix(line: &str) -> Option<(&str, String)> {
    let mut rest = line;
    if let Some(stripped) = rest.strip_prefix('@') {
        // Skip the tags block up to the first space.
        let space = stripped.find(' ')?;
        rest = &stripped[space + 1..];
    }
    let prefix = rest.strip_prefix(':')?;
    let space = prefix.find(' ')?;
    let (source, after) = (&prefix[..space], &prefix[space + 1..]);
    // `after` should start with the command. Confirm it's JOIN.
    let cmd = after.split_ascii_whitespace().next()?;
    if !cmd.eq_ignore_ascii_case("JOIN") {
        return None;
    }
    let bang = source.find('!')?;
    let nick = &source[..bang];
    let at = source[bang + 1..].find('@')?;
    let host = &source[bang + 1 + at + 1..];
    // IRC convention bounds nicks to 30 chars and hostnames to 64 (RFC
    // 2812 §1.3). We allow generous headroom to account for cloak
    // formats but still reject pathological inputs that would let a
    // hostile peer eat memory in our nick_hosts cache.
    const MAX_NICK_LEN: usize = 64;
    const MAX_HOST_LEN: usize = 256;
    if nick.is_empty() || nick.len() > MAX_NICK_LEN {
        return None;
    }
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return None;
    }
    // Reject control characters in either component. They have no business
    // appearing in a real prefix, and rendering them would let a hostile
    // peer move the terminal cursor through our system messages.
    let bad = |s: &str| s.chars().any(|c| c.is_control());
    if bad(nick) || bad(host) {
        return None;
    }
    Some((nick, host.to_string()))
}

fn format_timestamp(tags: &std::collections::HashMap<String, String>) -> String {
    if let Some(ts) = tags.get("time")
        && let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts)
    {
        return dt
            .with_timezone(&chrono::Local)
            .format("%H:%M:%S")
            .to_string();
    }
    chrono::Local::now().format("%H:%M:%S").to_string()
}

fn parse_timestamp_ms(tags: &std::collections::HashMap<String, String>) -> i64 {
    if let Some(ts) = tags.get("time")
        && let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts)
    {
        return dt.timestamp_millis();
    }
    chrono::Local::now().timestamp_millis()
}

/// When a channel or DM buffer becomes active, request `CHATHISTORY LATEST`
/// once — the same "fetch history on view" the web client does. Channels
/// only receive a server-side history push on a *fresh* JOIN; a multi-device
/// attach (a second session of a DID already in the channel) gets JOIN/NAMES
/// but no history push, so without this an attaching device is blank. The
/// batch flush dedups by msgid, so overlap with a fresh-join push is
/// harmless. No-op for status/P2P buffers and anything already requested.
///
/// Guests skip *DM* history: guest DMs aren't persisted (both sides need a
/// DID), so the request has nothing to return and the server rejects it with
/// ACCOUNT_REQUIRED — which would then surface as an error in the DM window.
/// Channel history is fine for guests.
async fn maybe_fetch_history(app: &mut crate::app::App, handle: &client::ClientHandle) {
    let key = app.active_buffer.clone();
    let is_channel = key.starts_with('#') || key.starts_with('&');
    let eligible = key != "status"
        && !key.starts_with("p2p:")
        && app.buffers.contains_key(&key)
        && (is_channel || app.authenticated_did.is_some());
    if !eligible || app.history_requested.contains(&key) {
        return;
    }
    app.history_requested.insert(key.clone());
    let _ = handle.raw(&format!("CHATHISTORY LATEST {key} * 50")).await;
}

fn push_line_to_buffer(
    app: &mut crate::app::App,
    batch_id: Option<&String>,
    buf_name: &str,
    timestamp_ms: i64,
    line: crate::app::BufferLine,
) {
    if let Some(id) = batch_id
        && app.batches.contains_key(id)
    {
        app.add_batch_line(id, timestamp_ms, line);
        return;
    }
    app.buffer_mut(buf_name).push(line);
}

fn format_link_preview(preview: &freeq_sdk::media::LinkPreview) -> String {
    let mut parts = vec!["🔗".to_string()];
    if let Some(ref title) = preview.title {
        parts.push(title.clone());
    }
    if let Some(ref desc) = preview.description {
        // Truncate long descriptions
        let short = if desc.len() > 120 {
            format!("{}…", &desc[..120])
        } else {
            desc.clone()
        };
        parts.push(format!("— {short}"));
    }
    parts.push(format!("({})", preview.url));
    parts.join(" ")
}

fn format_media_display(media: &freeq_sdk::media::MediaAttachment) -> String {
    let type_icon = if media.is_image() {
        "🖼"
    } else if media.is_video() {
        "🎬"
    } else if media.is_audio() {
        "🎵"
    } else {
        "📎"
    };

    let mut parts = vec![format!("{type_icon} [{ct}]", ct = media.content_type)];

    if let Some(ref alt) = media.alt {
        parts.push(alt.clone());
    }

    if let (Some(w), Some(h)) = (media.width, media.height) {
        parts.push(format!("{w}×{h}"));
    }

    if let Some(size) = media.size {
        parts.push(format_file_size(size));
    }

    parts.push(media.url.clone());
    parts.join(" ")
}

fn format_file_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn try_nick_complete(app: &mut App) {
    let cursor = app.editor.cursor;
    let text = &app.editor.text;

    // Find the word fragment before the cursor
    let before_cursor = &text[..cursor];
    let word_start = before_cursor.rfind(' ').map(|i| i + 1).unwrap_or(0);
    let fragment = &before_cursor[word_start..];
    if fragment.is_empty() {
        return;
    }

    let fragment_lower = fragment.to_lowercase();

    // Get nicks from the current buffer
    let nicks = match app.buffers.get(&app.active_buffer) {
        Some(buf) => &buf.nicks,
        None => return,
    };

    // Find first matching nick (strip @ and + prefixes for comparison)
    let matching = nicks.iter().find_map(|n| {
        let bare = n.trim_start_matches(['@', '+']);
        if bare.to_lowercase().starts_with(&fragment_lower) {
            Some(bare.to_string())
        } else {
            None
        }
    });

    if let Some(completion) = matching {
        let suffix = if word_start == 0 { ": " } else { " " };
        let after = &text[cursor..];
        let new_text = format!("{}{}{}{}", &text[..word_start], completion, suffix, after,);
        let new_cursor = word_start + completion.len() + suffix.len();
        app.editor.text = new_text;
        app.editor.cursor = new_cursor;
    }
}

#[cfg(test)]
mod tests {
    use super::parse_join_prefix;
    use super::{
        answer_for_error_status, ctcp_action, format_verify_verdict, key_set_url,
        server_did_from_signing_key, server_kid_from_public_key, server_kids_from_key_set,
        signature_of, verify_answer_line, verify_api_base,
    };
    use super::{
        format_file_size, format_link_preview, format_media_display, format_timestamp,
        parse_timestamp_ms, try_nick_complete,
    };
    use crate::app::{App, Buffer};
    use freeq_sdk::media::{LinkPreview, MediaAttachment};
    use std::collections::{HashMap, HashSet};

    fn session() -> freeq_sdk::oauth::OAuthSession {
        freeq_sdk::oauth::OAuthSession {
            did: "did:plc:alice".to_string(),
            handle: "alice.test".to_string(),
            access_token: "AT".to_string(),
            pds_url: "https://pds.test".to_string(),
            dpop_key: freeq_sdk::oauth::DpopKey::generate(),
            dpop_nonce: None,
            scope: "atproto".to_string(),
        }
    }

    #[test]
    fn only_the_oauth_sign_in_marks_the_connect_as_a_new_sign_in() {
        assert!(super::device_key_setup(&session(), true).fresh_sign_in);
        assert!(!super::device_key_setup(&session(), false).fresh_sign_in);
    }

    #[test]
    fn a_reconnect_is_never_a_new_sign_in() {
        let config = freeq_sdk::client::ConnectConfig {
            fresh_sign_in: true,
            ..Default::default()
        };
        assert!(!super::reconnect_config(&config).fresh_sign_in);
    }

    /// The one-shot send's wait on `events`, in the order the SDK sends
    /// them, for `#chan`.
    async fn waited_to_send(events: Vec<freeq_sdk::event::Event>) -> anyhow::Result<()> {
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        for event in events {
            tx.send(event).await.unwrap();
        }
        super::wait_to_send(&mut rx, "#chan", std::time::Duration::from_millis(500)).await
    }

    /// Each refusal, and a try-again, ends the send with its Refusal, whose
    /// text is the server's sentence alone.
    #[tokio::test]
    async fn a_refusal_or_a_try_again_ends_the_send_with_the_sentence() {
        use freeq_sdk::event::Event;
        use freeq_sdk::refusal::Refusal;
        let words = "The server's sentence.";
        for (verdict, want) in [
            (
                Event::SigningKeyRefused {
                    reason: words.into(),
                },
                Refusal::SigningKey(words.into()),
            ),
            (
                Event::AuthFailed {
                    reason: words.into(),
                },
                Refusal::Final(words.into()),
            ),
            (
                Event::AuthFailedRetry {
                    reason: words.into(),
                },
                Refusal::TryAgain(words.into()),
            ),
        ] {
            let drop = Event::Disconnected {
                reason: words.into(),
            };
            let err = waited_to_send(vec![verdict, drop]).await.unwrap_err();
            assert_eq!(err.downcast_ref::<Refusal>(), Some(&want));
            assert_eq!(err.to_string(), words);
        }
    }

    /// A drop is a plain error, before the server lets the send in and
    /// while it waits for the join.
    #[tokio::test]
    async fn a_drop_ends_the_send_with_an_error() {
        use freeq_sdk::event::Event;
        let drop = || Event::Disconnected {
            reason: "Connection reset".into(),
        };
        let err = waited_to_send(vec![drop()]).await.unwrap_err();
        assert!(err.downcast_ref::<freeq_sdk::refusal::Refusal>().is_none());
        assert!(err.to_string().contains("Connection reset"), "{err}");
        let registered = Event::Registered { nick: "me".into() };
        let err = waited_to_send(vec![registered, drop()]).await.unwrap_err();
        assert_eq!(err.to_string(), "Disconnected: Connection reset");
    }

    /// A key or sign-in refused while the send waits for the join ends it
    /// with the server's sentence alone, not the drop that follows.
    #[tokio::test]
    async fn a_refusal_during_the_join_wait_ends_the_send_with_the_sentence() {
        use freeq_sdk::event::Event;
        let words = "The server's sentence.";
        let registered = Event::Registered { nick: "me".into() };
        let refused = Event::SigningKeyRefused {
            reason: words.into(),
        };
        let drop = Event::Disconnected {
            reason: words.into(),
        };
        let err = waited_to_send(vec![registered, refused, drop])
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), words);
    }

    /// Let in, and the channel joined: the send goes ahead.
    #[tokio::test]
    async fn the_send_goes_ahead_once_the_channel_is_joined() {
        use freeq_sdk::event::Event;
        let registered = Event::Registered { nick: "me".into() };
        let joined = Event::NamesEnd {
            channel: "#Chan".into(),
        };
        assert!(waited_to_send(vec![registered, joined]).await.is_ok());
    }

    /// A handle for process_irc_event, on a socket nothing reads.
    async fn idle_handle() -> freeq_sdk::client::ClientHandle {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (handle, _events) = freeq_sdk::client::connect_with_stream(
            freeq_sdk::client::EstablishedConnection::Plain(stream),
            freeq_sdk::client::ConnectConfig::default(),
            None,
        );
        handle
    }

    fn app_in_room(reauth_helps: bool) -> crate::app::App {
        let mut app = crate::app::App::new("me", false);
        app.reauth_helps = reauth_helps;
        app.buffer_mut("#room");
        app.active_buffer = "#room".to_string();
        app
    }

    fn last_lines(app: &crate::app::App, n: usize) -> Vec<String> {
        let room = &app.buffers["#room"].messages;
        room.iter()
            .skip(room.len().saturating_sub(n))
            .map(|l| l.text.clone())
            .collect()
    }

    /// A refused key reaches the TUI as the SDK reports it: the verdict with
    /// the server's sentence, then the drop. A TUI that signed in shows the
    /// sentence and how to sign in again, and stays down.
    #[tokio::test]
    async fn a_refused_key_shows_the_sentence_and_the_reauth_line_and_does_not_reconnect() {
        use freeq_sdk::event::Event;
        let handle = idle_handle().await;
        let mut app = app_in_room(true);
        let words = "This device was signed out from another device. Sign in again to continue.";
        for event in [
            Event::Registered { nick: "me".into() },
            Event::SigningKeyRefused {
                reason: words.into(),
            },
            Event::Disconnected {
                reason: words.into(),
            },
        ] {
            super::process_irc_event(&mut app, event, &handle);
        }
        assert!(!app.reconnect_pending, "no reconnect is scheduled");
        assert_eq!(
            last_lines(&app, 2),
            vec![words.to_string(), crate::app::REAUTH_LINE.to_string()]
        );
    }

    /// A final sign-in refusal is the same: the sentence, the reauth line,
    /// no reconnect.
    #[tokio::test]
    async fn a_refused_sign_in_shows_the_sentence_and_the_reauth_line_and_does_not_reconnect() {
        use freeq_sdk::event::Event;
        let handle = idle_handle().await;
        let mut app = app_in_room(true);
        let words = "This sign-in token is not valid.";
        for event in [
            Event::AuthFailed {
                reason: words.into(),
            },
            Event::Disconnected {
                reason: words.into(),
            },
        ] {
            super::process_irc_event(&mut app, event, &handle);
        }
        assert!(!app.reconnect_pending, "no reconnect is scheduled");
        assert_eq!(
            last_lines(&app, 2),
            vec![words.to_string(), crate::app::REAUTH_LINE.to_string()]
        );
    }

    /// A guest the server refuses never signed in: the sentence alone, which
    /// already says what the server requires.
    #[tokio::test]
    async fn a_refused_guest_shows_the_sentence_alone() {
        use freeq_sdk::event::Event;
        let handle = idle_handle().await;
        let mut app = app_in_room(false);
        let words = "This server requires authentication.";
        for event in [
            Event::AuthFailed {
                reason: words.into(),
            },
            Event::Disconnected {
                reason: words.into(),
            },
        ] {
            super::process_irc_event(&mut app, event, &handle);
        }
        assert!(!app.reconnect_pending, "no reconnect is scheduled");
        assert_eq!(last_lines(&app, 1), vec![words.to_string()]);
        assert!(
            app.buffers
                .values()
                .flat_map(|b| b.messages.iter())
                .all(|l| l.text != crate::app::REAUTH_LINE),
            "a guest is not told to sign in again"
        );
    }

    /// A try-again shows the sentence and keeps reconnecting; once the server
    /// lets the TUI in, the wait starts again at the SDK's first one.
    #[tokio::test]
    async fn a_try_again_reconnects_and_registration_resets_the_wait() {
        use freeq_sdk::event::Event;
        let first = freeq_sdk::client::ReconnectConfig::default().initial_delay;
        let handle = idle_handle().await;
        let mut app = app_in_room(true);
        assert_eq!(app.reconnect_delay, first, "the first wait is the SDK's");
        app.reconnect_delay = std::time::Duration::from_secs(16);
        let words = "Your identity could not be checked just now. Try again shortly.";
        for event in [
            Event::AuthFailedRetry {
                reason: words.into(),
            },
            Event::Disconnected {
                reason: words.into(),
            },
        ] {
            super::process_irc_event(&mut app, event, &handle);
        }
        assert!(app.reconnect_pending, "it reconnects");
        assert!(!app.signed_out);
        assert_eq!(last_lines(&app, 1), vec![words.to_string()]);
        assert_eq!(
            app.reconnect_delay,
            std::time::Duration::from_secs(16),
            "the wait is kept"
        );
        super::process_irc_event(&mut app, Event::Registered { nick: "me".into() }, &handle);
        assert_eq!(app.reconnect_delay, first);
    }

    /// The try-again sentence is said once, not at every attempt, until the
    /// server lets the TUI in; a try-again after that is said again.
    #[tokio::test]
    async fn a_try_again_is_said_once_until_the_tui_is_let_in() {
        use freeq_sdk::event::Event;
        let handle = idle_handle().await;
        let mut app = app_in_room(true);
        let words = "Your identity could not be checked just now. Try again shortly.";
        let said = |app: &crate::app::App| {
            app.buffers["#room"]
                .messages
                .iter()
                .filter(|l| l.text == words)
                .count()
        };
        let attempt = |app: &mut crate::app::App| {
            for event in [
                Event::AuthFailedRetry {
                    reason: words.into(),
                },
                Event::Disconnected {
                    reason: words.into(),
                },
            ] {
                super::process_irc_event(app, event, &handle);
            }
        };
        for _ in 0..3 {
            attempt(&mut app);
        }
        assert_eq!(said(&app), 1, "three attempts, one line");
        assert!(app.reconnect_pending, "it keeps reconnecting");
        super::process_irc_event(&mut app, Event::Registered { nick: "me".into() }, &handle);
        attempt(&mut app);
        assert_eq!(said(&app), 2, "said again after the TUI was let in");
    }

    /// At sign-in the TUI is in its status buffer, where the drop after each
    /// verdict wrote "Disconnected: <sentence>". The sentence is said once:
    /// three try-agains add it once, and a refusal after them once more,
    /// with no "Disconnected:" line repeating either.
    #[tokio::test]
    async fn the_status_buffer_says_each_sentence_once() {
        use freeq_sdk::event::Event;
        let handle = idle_handle().await;
        let mut app = crate::app::App::new("me", false);
        assert_eq!(app.active_buffer, "status");
        let retry = "Your identity could not be checked just now. Try again shortly.";
        let refusal = "This sign-in token is not valid. Sign in again to continue.";
        for _ in 0..3 {
            super::process_irc_event(
                &mut app,
                Event::AuthFailedRetry {
                    reason: retry.into(),
                },
                &handle,
            );
            super::process_irc_event(
                &mut app,
                Event::Disconnected {
                    reason: retry.into(),
                },
                &handle,
            );
        }
        super::process_irc_event(
            &mut app,
            Event::AuthFailed {
                reason: refusal.into(),
            },
            &handle,
        );
        super::process_irc_event(
            &mut app,
            Event::Disconnected {
                reason: refusal.into(),
            },
            &handle,
        );
        let lines: Vec<&str> = app.buffers["status"]
            .messages
            .iter()
            .map(|l| l.text.as_str())
            .collect();
        assert_eq!(
            lines.iter().filter(|l| l.contains(retry)).count(),
            1,
            "{lines:?}"
        );
        assert_eq!(
            lines.iter().filter(|l| l.contains(refusal)).count(),
            1,
            "{lines:?}"
        );
        assert!(
            lines.iter().all(|l| !l.starts_with("Disconnected:")),
            "{lines:?}"
        );
        // A drop with no verdict before it still says so.
        super::process_irc_event(
            &mut app,
            Event::Disconnected {
                reason: "EOF".into(),
            },
            &handle,
        );
        assert_eq!(
            app.buffers["status"]
                .messages
                .back()
                .map(|l| l.text.as_str()),
            Some("Disconnected: EOF")
        );
    }

    /// `--reauth` signs a TUI in again only when it signed in with a handle;
    /// a key-file or generated-key sign-in, and a guest, get the sentence
    /// alone.
    #[test]
    fn only_a_handle_sign_in_is_told_to_restart_with_reauth() {
        assert!(super::reauth_helps(Some("alice.bsky.social"), true));
        assert!(
            !super::reauth_helps(None, true),
            "a key file or a generated key"
        );
        assert!(!super::reauth_helps(None, false), "a guest");
    }

    /// A reconnect's socket opening is not being back: "Reconnected!" waits
    /// for the server to let the TUI in, so attempts it refuses or defers
    /// say nothing of the kind.
    #[tokio::test]
    async fn reconnected_is_said_only_once_the_server_lets_the_tui_in() {
        use freeq_sdk::event::Event;
        let handle = idle_handle().await;
        let mut app = crate::app::App::new("me", false);
        let retry = "Your identity could not be checked just now. Try again shortly.";
        let reconnected = |app: &crate::app::App| {
            app.buffers["status"]
                .messages
                .iter()
                .filter(|l| l.text == "Reconnected!")
                .count()
        };
        for _ in 0..3 {
            // What the reconnect loop does when the socket opens.
            app.reconnecting = true;
            super::process_irc_event(
                &mut app,
                Event::AuthFailedRetry {
                    reason: retry.into(),
                },
                &handle,
            );
            super::process_irc_event(
                &mut app,
                Event::Disconnected {
                    reason: retry.into(),
                },
                &handle,
            );
        }
        assert_eq!(reconnected(&app), 0, "the server deferred every attempt");
        app.reconnecting = true;
        super::process_irc_event(&mut app, Event::Registered { nick: "me".into() }, &handle);
        assert_eq!(reconnected(&app), 1);
        // A later registration that was no reconnect says nothing more.
        super::process_irc_event(&mut app, Event::Registered { nick: "me".into() }, &handle);
        assert_eq!(reconnected(&app), 1);
    }

    /// A handle on a loopback socket the test has accepted and holds, with
    /// the handle's events. Nothing is sent to it, so the connection stays
    /// unregistered.
    async fn unregistered_handle() -> (
        freeq_sdk::client::ClientHandle,
        tokio::sync::mpsc::Receiver<freeq_sdk::event::Event>,
        tokio::net::TcpStream,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server_end, _) = listener.accept().await.unwrap();
        let (handle, events) = freeq_sdk::client::connect_with_stream(
            freeq_sdk::client::EstablishedConnection::Plain(stream),
            freeq_sdk::client::ConnectConfig::default(),
            None,
        );
        (handle, events, server_end)
    }

    /// What /reconnect asks for: a reconnect, due now.
    fn reconnect_due_now(app: &crate::app::App) -> bool {
        app.reconnect_pending
            && app
                .reconnect_at
                .is_some_and(|at| at <= std::time::Instant::now())
    }

    /// /reconnect closes the connection it has: QUIT goes out on it, here
    /// before the server has let it in, and the reconnect is due at once.
    #[tokio::test]
    async fn reconnect_quits_the_live_connection_and_reconnects_at_once() {
        use tokio::io::AsyncReadExt;
        let (handle, _events, mut server_end) = unregistered_handle().await;
        let mut app = crate::app::App::new("me", false);
        super::process_input(&mut app, &handle, "/reconnect")
            .await
            .unwrap();
        assert!(reconnect_due_now(&app));
        assert!(!app.should_quit);
        // A quit before registration ends the connection, so the socket reads
        // to its end: what the SDK wrote on connecting, then the QUIT.
        let mut got = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            server_end.read_to_string(&mut got),
        )
        .await
        .expect("the connection ends")
        .unwrap();
        assert_eq!(
            got.lines().collect::<Vec<_>>(),
            vec![
                "CAP LS 302",
                "NICK user",
                "USER user 0 * :IRC AT SDK User",
                "QUIT :Reconnecting",
            ]
        );
    }

    /// On a connection that has already gone, /reconnect has nothing to
    /// close: it does not end the TUI, and it reconnects.
    #[tokio::test]
    async fn reconnect_on_a_gone_connection_keeps_the_tui_and_reconnects() {
        let (handle, mut events, server_end) = unregistered_handle().await;
        drop(server_end);
        // The connection reads its end and stops; its events close with it.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while events.recv().await.is_some() {}
        })
        .await
        .expect("the connection ends");
        assert!(handle.quit(None).await.is_err(), "the handle is dead");
        let mut app = crate::app::App::new("me", false);
        super::process_input(&mut app, &handle, "/reconnect")
            .await
            .unwrap();
        assert!(reconnect_due_now(&app));
        assert!(!app.should_quit);
    }

    /// A device the server signed out stays down after a drop, but
    /// /reconnect is the user asking: it reconnects.
    #[tokio::test]
    async fn reconnect_reconnects_a_signed_out_device() {
        let handle = idle_handle().await;
        let mut app = crate::app::App::new("me", false);
        app.signed_out = true;
        super::process_input(&mut app, &handle, "/reconnect")
            .await
            .unwrap();
        assert!(reconnect_due_now(&app));
    }

    /// The old connection's own drop can reach the TUI after /reconnect: its
    /// events are replaced only once the new socket opens, and kept when that
    /// fails. On a signed-out device the drop neither cancels the reconnect
    /// nor moves it.
    #[tokio::test]
    async fn the_old_connections_drop_does_not_cancel_reconnect_on_a_signed_out_device() {
        use freeq_sdk::event::Event;
        let handle = idle_handle().await;
        let mut app = crate::app::App::new("me", false);
        app.signed_out = true;
        super::process_input(&mut app, &handle, "/reconnect")
            .await
            .unwrap();
        let due = app.reconnect_at;
        super::process_irc_event(
            &mut app,
            Event::Disconnected {
                reason: "EOF".into(),
            },
            &handle,
        );
        assert!(app.reconnect_pending, "the reconnect stands");
        assert_eq!(app.reconnect_at, due, "and is not moved");
    }

    fn tags(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    const SERVER_KID: &str = "c2VydmVya2lkMDAwMDAw";
    const RETIRED_KID: &str = "cmV0aXJlZGtpZDAwMDAw";

    /// The server's key set as a session holds it: the kids fetched, the kids
    /// whose re-fetch has come back, and the kids waiting on one.
    struct Keys {
        kids: HashSet<String>,
        refetched: HashSet<String>,
        pending: HashSet<String>,
    }

    impl Keys {
        fn of(kids: &[&str]) -> Self {
            Keys {
                kids: kids.iter().map(|k| k.to_string()).collect(),
                refetched: HashSet::new(),
                pending: HashSet::new(),
            }
        }

        /// A re-fetch for `kid` came back, and the set still did not list it.
        fn refetched(mut self, kid: &str) -> Self {
            self.refetched.insert(kid.to_string());
            self
        }

        fn check(&mut self, tags: &HashMap<String, String>) -> (bool, Option<String>, bool) {
            signature_of(tags, &self.kids, &self.refetched, &mut self.pending)
        }
    }

    #[test]
    fn a_signed_message_carries_its_signature_and_the_account_it_binds() {
        let (signed, account, _) = Keys::of(&[SERVER_KID])
            .refetched("senderkid")
            .check(&tags(&[
                ("+freeq.at/sig", "ed25519:senderkid:c2ln"),
                ("account", "did:plc:alice"),
                ("msgid", "01ABC"),
            ]));
        assert!(signed);
        assert_eq!(account.as_deref(), Some("did:plc:alice"));
    }

    #[test]
    fn an_unsigned_message_claims_nothing() {
        let mut keys = Keys::of(&[SERVER_KID]);
        let (signed, account, refetch) = keys.check(&tags(&[("account", "did:plc:alice")]));
        assert!(!signed, "an account tag is not a signature");
        assert!(!refetch);
        assert_eq!(account.as_deref(), Some("did:plc:alice"));

        let (signed, account, _) = keys.check(&tags(&[]));
        assert!(!signed);
        assert_eq!(account, None);
    }

    /// The marker says the *sender* signed. A server signing on a client's
    /// behalf produces the same tag under its own key, and marking that would
    /// credit the sender with a claim they never made.
    #[test]
    fn a_server_signature_is_not_the_senders_signature() {
        let mut keys = Keys::of(&[SERVER_KID]);
        let (signed, _, refetch) = keys.check(&tags(&[(
            "+freeq.at/sig",
            &format!("ed25519:{SERVER_KID}:c2ln"),
        )]));
        assert!(!signed, "the server's own key must not earn the marker");
        assert!(!refetch, "a kid in the set needs no re-fetch");

        // An older server signs in a bare-base64 form with no key id at all.
        let (signed, _, _) = keys.check(&tags(&[(
            "+freeq.at/sig",
            "HNKqMdYu9tHikBPgAqjrI3OM3s1wyERKFjGNjKjw",
        )]));
        assert!(
            !signed,
            "a signature we cannot attribute is not the sender's"
        );
    }

    /// After a rotation the set lists the server's old key too, so a line the
    /// old key signed is still the server's.
    #[test]
    fn a_line_signed_by_a_retired_server_key_is_not_the_senders() {
        let mut keys = Keys::of(&[SERVER_KID, RETIRED_KID]);
        let (signed, _, refetch) = keys.check(&tags(&[(
            "+freeq.at/sig",
            &format!("ed25519:{RETIRED_KID}:c2ln"),
        )]));
        assert!(!signed);
        assert!(!refetch);
    }

    /// A kid the set does not list might be a key the server rotated to since
    /// the set was fetched: it is asked about once, and nothing is decided
    /// until the answer is back.
    #[test]
    fn an_unfamiliar_kid_triggers_exactly_one_refetch() {
        let mut keys = Keys::of(&[SERVER_KID]);
        let line = tags(&[("+freeq.at/sig", "ed25519:newkid:c2ln")]);
        assert_eq!(
            keys.check(&line),
            (false, None, true),
            "the first sighting asks"
        );
        assert_eq!(
            keys.check(&line),
            (false, None, false),
            "a second waits, asking nothing"
        );
        assert!(keys.pending.contains("newkid"));
    }

    /// The answer decides: a kid still absent is the sender's, a kid the new
    /// set lists is the server's.
    #[test]
    fn the_refetched_set_decides_an_unfamiliar_kid() {
        let mut app = crate::app::App::new("me", false);
        app.server_signing_kids.insert(SERVER_KID.to_string());
        let sender = tags(&[("+freeq.at/sig", "ed25519:senderkid:c2ln")]);
        let rotated = tags(&[("+freeq.at/sig", "ed25519:rotatedkid:c2ln")]);
        for line in [&sender, &rotated] {
            let (_, _, refetch) = signature_of(
                line,
                &app.server_signing_kids,
                &app.server_kids_refetched,
                &mut app.server_kids_refetch_pending,
            );
            assert!(refetch);
        }

        app.server_key_set_arrived(
            [SERVER_KID, "rotatedkid"]
                .iter()
                .map(|k| k.to_string())
                .collect(),
        );
        let mut decide = |line: &HashMap<String, String>| {
            signature_of(
                line,
                &app.server_signing_kids,
                &app.server_kids_refetched,
                &mut app.server_kids_refetch_pending,
            )
        };
        assert_eq!(
            decide(&sender),
            (true, None, false),
            "still absent: the sender's"
        );
        assert_eq!(
            decide(&rotated),
            (false, None, false),
            "now listed: the server's"
        );
    }

    /// The server names the DID its key set is published under; a server
    /// whose name is not the host we connected to still answers.
    #[test]
    fn the_key_set_is_asked_for_under_the_did_the_server_names() {
        let body = serde_json::json!({ "public_key": "x", "did": "did:web:freeq" });
        let did = server_did_from_signing_key(&body).expect("a did:web");
        assert_eq!(did, "did:web:freeq");
        assert_eq!(
            key_set_url("127.0.0.1:6667", &did),
            "http://127.0.0.1:8080/api/v1/signing-keys/did:web:freeq"
        );
        assert_eq!(
            key_set_url("irc.example.com:6697", "did:web:chat.example.com"),
            "https://irc.example.com/api/v1/signing-keys/did:web:chat.example.com"
        );
    }

    #[test]
    fn a_signing_key_answer_without_a_usable_did_names_nothing() {
        for body in [
            serde_json::json!({ "public_key": "x" }),
            serde_json::json!({ "did": "did:plc:notaserver" }),
            serde_json::json!({ "did": "did:web:x/../../elsewhere" }),
            serde_json::json!({ "did": 7 }),
        ] {
            assert_eq!(server_did_from_signing_key(&body), None, "{body}");
        }
    }

    /// An empty key set says nothing about whose a kid is, even after a
    /// re-fetch came back empty; and while the set is empty nothing is asked.
    #[test]
    fn an_empty_key_set_marks_nothing() {
        let line = tags(&[("+freeq.at/sig", "ed25519:senderkid:c2ln")]);
        assert_eq!(Keys::of(&[]).check(&line), (false, None, false));
        assert_eq!(
            Keys::of(&[]).refetched("senderkid").check(&line),
            (false, None, false)
        );

        let mut app = crate::app::App::new("me", false);
        app.server_key_set_arrived(HashSet::new());
        let decided = signature_of(
            &line,
            &app.server_signing_kids,
            &app.server_kids_refetched,
            &mut app.server_kids_refetch_pending,
        );
        assert_eq!(decided, (false, None, false));
    }

    /// A re-fetch that never answers leaves the kid waiting, unmarked.
    #[test]
    fn a_failed_refetch_marks_nothing() {
        let mut keys = Keys::of(&[SERVER_KID]);
        let line = tags(&[("+freeq.at/sig", "ed25519:newkid:c2ln")]);
        assert_eq!(keys.check(&line), (false, None, true));
        for _ in 0..3 {
            assert_eq!(keys.check(&line), (false, None, false));
        }
    }

    #[test]
    fn the_key_set_lists_every_kid_the_server_published() {
        let pubkey = "9uyAsw2ckm4rhDIMctwH9Ev0gwQ1S1a9nRfsH0AwlD0";
        let body = serde_json::json!({
            "public_key": pubkey,
            "keys": [{ "kid": SERVER_KID }, { "kid": RETIRED_KID }],
        });
        let kids = server_kids_from_key_set(&body);
        assert!(kids.contains(SERVER_KID) && kids.contains(RETIRED_KID));
        assert!(kids.contains(&server_kid_from_public_key(pubkey).unwrap()));
        assert!(server_kids_from_key_set(&serde_json::json!({})).is_empty());
    }

    /// An action to an unnamed peer waits for the WHOIS like any other DM,
    /// and comes out of the wait as the exact bytes it went in as — a CTCP
    /// action that lost its framing on the way through would render as
    /// literal text on every client that received it.
    #[test]
    fn an_action_held_for_an_unidentified_peer_keeps_its_ctcp_framing() {
        let body = ctcp_action("waves");
        assert_eq!(body, "\u{1}ACTION waves\u{1}");

        let mut app = crate::app::App::new("me", false);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        app.hold_dm("bob", &body, deadline);
        assert!(
            app.ready_dms(std::time::Instant::now(), |_| false)
                .is_empty()
        );

        let ready = app.ready_dms(std::time::Instant::now(), |t| t == "bob");
        assert_eq!(ready, vec![("bob".to_string(), body)]);
    }

    /// A message relayed from another server was signed under a key that is
    /// not ours whether its sender signed it or its origin server signed for
    /// them — and only one of those is the sender's claim. The kid comparison
    /// cannot separate them, so a relayed message never gets the marker.
    /// `/verify` still answers for it; the server holds the keys we don't.
    #[test]
    fn a_relayed_message_never_wears_the_senders_lock() {
        let foreign = tags(&[
            ("+freeq.at/sig", "ed25519:someforeignkid:c2ln"),
            ("+freeq.at/origin", "other.server"),
            ("account", "did:plc:alice"),
        ]);
        let (signed, account, refetch) = Keys::of(&[SERVER_KID])
            .refetched("someforeignkid")
            .check(&foreign);
        assert!(
            !signed,
            "a foreign server's key is not ours either — that is the whole problem"
        );
        assert!(!refetch, "a relayed line asks nothing");
        assert_eq!(
            account.as_deref(),
            Some("did:plc:alice"),
            "the account still travels; only the marker is withheld"
        );

        // And it holds regardless of what we know about our own server: the
        // rule is about provenance, not about the comparison succeeding.
        let (signed, _, _) = Keys::of(&[]).check(&foreign);
        assert!(!signed);
    }

    /// Not knowing the server's key means not being able to tell the two
    /// apart. Silence is the honest answer; a lock would be a guess.
    #[test]
    fn without_the_servers_key_nothing_is_marked() {
        let (signed, _, _) =
            Keys::of(&[]).check(&tags(&[("+freeq.at/sig", "ed25519:senderkid:c2ln")]));
        assert!(!signed);
    }

    #[test]
    fn the_servers_key_id_comes_from_its_published_key() {
        // The published key is base64url; the id is the same digest every
        // signer derives, so a tag's kid can be compared against it directly.
        let pubkey = "9uyAsw2ckm4rhDIMctwH9Ev0gwQ1S1a9nRfsH0AwlD0";
        let kid = server_kid_from_public_key(pubkey).expect("derives");
        assert_eq!(kid.len(), 22, "a key id is 22 base64url chars, got {kid}");
        assert_eq!(server_kid_from_public_key("not base64!!"), None);
    }

    #[test]
    fn the_verify_endpoint_lives_on_the_server_we_are_connected_to() {
        assert_eq!(
            verify_api_base("irc.zerosum.org:6697"),
            "https://irc.zerosum.org"
        );
        assert_eq!(verify_api_base("irc.freeq.at"), "https://irc.freeq.at");
        // A local server serves its web API on the port it defaults to,
        // in the clear — a self-signed https guess would just fail.
        assert_eq!(verify_api_base("127.0.0.1:6667"), "http://127.0.0.1:8080");
        assert_eq!(verify_api_base("localhost:6667"), "http://localhost:8080");
    }

    /// Every word the reader is shown is a word they can act on. The wire
    /// vocabulary — the verdict names, the key names — stays on the wire.
    #[test]
    fn a_verdict_reads_as_who_vouches_for_the_message() {
        // The pass condition: the sender's own device signed it.
        let v = format_verify_verdict(&serde_json::json!({
            "verification": { "verdict": "valid", "verified_by": "client-session-key" },
            "sender_did": "did:plc:alice",
        }));
        assert_eq!(v, "Verify: the sender's device signed it — did:plc:alice");

        // A server-signed message is honest but weaker — the server vouches,
        // not the sender, and the reader has to be able to tell.
        let v = format_verify_verdict(&serde_json::json!({
            "verification": { "verdict": "valid", "verified_by": "server-key" },
            "sender_did": "did:plc:alice",
        }));
        assert_eq!(
            v,
            "Verify: the server signed it, not the sender — did:plc:alice"
        );

        // A signature that fails is the one accusation this line ever makes.
        let v = format_verify_verdict(&serde_json::json!({
            "verification": { "verdict": "invalid", "verified_by": "client-session-key" },
            "sender_did": "did:plc:alice",
        }));
        assert_eq!(v, "Verify: the signature doesn't check out — did:plc:alice");

        // Nothing to check is not a failed check. Without a sender on file
        // there is nobody to name, so the line names nobody.
        let v = format_verify_verdict(&serde_json::json!({
            "verification": { "verdict": "unverifiable", "verified_by": "unsigned" },
        }));
        assert_eq!(v, "Verify: nothing was signed");

        // A key this server doesn't hold, a retired format, an algorithm it
        // doesn't know: all of them are the same fact to a reader.
        let v = format_verify_verdict(&serde_json::json!({
            "verification": { "verdict": "unverifiable", "verified_by": "unverifiable-unknown-key" },
        }));
        assert_eq!(v, "Verify: couldn't be checked here");
    }

    /// A `verified_by` this build has never heard of is still an answer to a
    /// person, and the token itself is not it. This pins the fallback that
    /// used to print the raw token straight through.
    #[test]
    fn an_answer_this_build_does_not_know_never_shows_its_token() {
        for body in [
            serde_json::json!({
                "verification": { "verdict": "unverifiable", "verified_by": "quantum-notary-2039" },
            }),
            serde_json::json!({ "verification": {} }),
            serde_json::json!({ "verification": { "verdict": "shrug" } }),
        ] {
            let v = format_verify_verdict(&body);
            assert_eq!(v, "Verify: couldn't be checked here", "{body}");
        }

        for token in [
            "valid",
            "invalid",
            "unverifiable",
            "unknown",
            "client-session-key",
            "server-key",
        ] {
            for body in [
                serde_json::json!({
                    "verification": { "verdict": "valid", "verified_by": "client-session-key" },
                }),
                serde_json::json!({
                    "verification": { "verdict": "invalid", "verified_by": "server-key" },
                }),
                serde_json::json!({
                    "verification": { "verdict": "unverifiable", "verified_by": "unsigned" },
                }),
                serde_json::json!({
                    "verification": { "verdict": "unverifiable", "verified_by": "unverifiable-unknown-key" },
                }),
            ] {
                let v = format_verify_verdict(&body);
                assert!(!v.contains(token), "wire vocabulary leaked: {v}");
            }
        }
    }

    #[test]
    fn a_mutations_verdict_names_the_act_it_covers() {
        // A reaction's event id resolves to the act, not to a message body.
        let v = format_verify_verdict(&serde_json::json!({
            "kind": "unreact",
            "actor_did": "did:plc:alice",
            "subject": "01ROOT",
            "emoji": "👍",
            "verification": { "verdict": "valid", "verified_by": "client-session-key" },
        }));
        assert_eq!(
            v,
            "Verify: unreact 👍 on 01ROOT by did:plc:alice — the sender's device signed it"
        );
    }

    /// A server with nothing on file for an id has given an answer, not
    /// failed. It is the ordinary outcome for anything it never stored — a DM
    /// between people it cannot key by DID is never persisted — so it reads
    /// as what it is, without the HTTP status the reader can do nothing with.
    #[test]
    fn an_event_the_server_never_stored_reads_as_no_record() {
        let line = verify_answer_line(&answer_for_error_status(404).expect("404 is an answer"));
        assert!(line.contains("no record"), "{line}");
        assert!(!line.contains("404"), "the status is not the point: {line}");
        assert!(!line.contains("failed"), "nothing failed here: {line}");
    }

    /// Anything else that comes back is a lookup that broke, and the reader
    /// has to be able to tell "there is no such event" from "I could not find
    /// out" — the second one is worth retrying and the first one is not.
    #[test]
    fn a_broken_lookup_still_says_what_broke() {
        for status in [500u16, 503, 403] {
            let e = answer_for_error_status(status)
                .err()
                .unwrap_or_else(|| panic!("{status} must not read as an answer"))
                .to_string();
            assert!(e.contains(&status.to_string()), "{e}");
            assert!(!e.contains("no record"), "{e}");
        }
    }

    #[test]
    fn a_verdict_the_server_did_not_send_is_not_invented() {
        let v = format_verify_verdict(&serde_json::json!({ "msgid": "01ABC" }));
        assert!(
            v.contains("no verdict"),
            "a missing verification block must read as missing, got: {v}"
        );
    }

    #[test]
    fn parse_join_prefix_basic() {
        let line = ":alice!~u@freeq/plc/abc123 JOIN #freeq";
        let (nick, host) = parse_join_prefix(line).expect("matches");
        assert_eq!(nick, "alice");
        assert_eq!(host, "freeq/plc/abc123");
    }

    #[test]
    fn parse_join_prefix_with_tags() {
        let line = "@account=alice;time=2026-05-13T12:00:00.000Z :alice!~u@freeq/guest JOIN #room";
        let (nick, host) = parse_join_prefix(line).expect("matches");
        assert_eq!(nick, "alice");
        assert_eq!(host, "freeq/guest");
    }

    #[test]
    fn parse_join_prefix_with_extended_join_params() {
        // Extended-join adds account + realname as params; prefix is unchanged.
        let line = ":alice!~u@freeq/plc/xyz JOIN #room account :Alice Doe";
        let (nick, host) = parse_join_prefix(line).expect("matches");
        assert_eq!(nick, "alice");
        assert_eq!(host, "freeq/plc/xyz");
    }

    #[test]
    fn parse_join_prefix_rejects_non_join() {
        let line = ":alice!~u@host PRIVMSG #room :hi";
        assert!(parse_join_prefix(line).is_none());
    }

    #[test]
    fn parse_join_prefix_rejects_serverless_prefix() {
        let line = "PING :keepalive";
        assert!(parse_join_prefix(line).is_none());
    }

    #[test]
    fn parse_join_prefix_rejects_malformed_prefix() {
        // No `!` ⇒ can't extract nick.
        let line = ":alice JOIN #room";
        assert!(parse_join_prefix(line).is_none());
    }

    /// SECURITY: a server (or wire injector) might emit a JOIN whose host
    /// part contains control characters. Those would land in nick_hosts
    /// and be rendered into the system message ("alice […] has joined")
    /// where they could move the cursor or repaint the screen. Reject any
    /// host that contains control characters (specifically CR/LF, NUL,
    /// or ESC).
    #[test]
    fn parse_join_prefix_rejects_control_chars_in_host() {
        let cases = [
            ":alice!~u@freeq/plc/abc\r JOIN #room",
            ":alice!~u@freeq/plc/abc\n JOIN #room",
            ":alice!~u@\x00evil JOIN #room",
            ":alice!~u@\x1b[31mEVIL JOIN #room",
        ];
        for line in cases {
            assert!(
                parse_join_prefix(line).is_none(),
                "must reject control-char host: {line:?}"
            );
        }
    }

    /// SECURITY: same hardening applied to the nick component — a
    /// crafted prefix with control chars in the nick must be rejected.
    #[test]
    fn parse_join_prefix_rejects_control_chars_in_nick() {
        let line = ":alice\x07!~u@freeq/plc/abc JOIN #room";
        assert!(parse_join_prefix(line).is_none());
    }

    /// DoS: an unbounded JOIN prefix lets a hostile peer push huge
    /// strings into our `nick_hosts` map (where the cap helps but each
    /// stored entry is still O(prefix-size) bytes). Reject anything
    /// where the nick or host part is longer than IRC convention.
    #[test]
    fn parse_join_prefix_rejects_giant_components() {
        let huge_host = "a".repeat(8192);
        let line = format!(":alice!~u@{huge_host} JOIN #room");
        assert!(
            parse_join_prefix(&line).is_none(),
            "must reject host longer than reasonable bound"
        );

        let huge_nick = "n".repeat(8192);
        let line = format!(":{huge_nick}!~u@freeq/plc/abc JOIN #room");
        assert!(parse_join_prefix(&line).is_none(), "must reject giant nick");
    }

    #[test]
    fn file_sizes_switch_unit_at_each_power_of_1024() {
        assert_eq!(format_file_size(0), "0B");
        assert_eq!(format_file_size(1023), "1023B");
        assert_eq!(format_file_size(1024), "1.0KB");
        assert_eq!(format_file_size(1536), "1.5KB");
        assert_eq!(format_file_size(1024 * 1024), "1.0MB");
        assert_eq!(format_file_size(5 * 1024 * 1024 + 512 * 1024), "5.5MB");
    }

    fn preview(title: Option<&str>, description: Option<&str>) -> LinkPreview {
        LinkPreview {
            url: "https://example.test/page".to_string(),
            title: title.map(str::to_string),
            description: description.map(str::to_string),
            thumb_url: None,
        }
    }

    #[test]
    fn a_link_preview_reads_title_then_description_then_url() {
        let line = format_link_preview(&preview(Some("Title"), Some("About it")));
        assert_eq!(line, "🔗 Title — About it (https://example.test/page)");
    }

    #[test]
    fn a_link_preview_leaves_out_what_the_page_did_not_give() {
        assert_eq!(
            format_link_preview(&preview(None, None)),
            "🔗 (https://example.test/page)"
        );
        assert_eq!(
            format_link_preview(&preview(Some("Only title"), None)),
            "🔗 Only title (https://example.test/page)"
        );
        assert_eq!(
            format_link_preview(&preview(None, Some("Only text"))),
            "🔗 — Only text (https://example.test/page)"
        );
    }

    #[test]
    fn a_link_description_is_cut_only_past_120_bytes() {
        let exact = "d".repeat(120);
        let line = format_link_preview(&preview(None, Some(&exact)));
        assert!(line.contains(&format!("— {exact} (")), "{line}");
        assert!(!line.contains('…'), "{line}");

        let long = "d".repeat(121);
        let line = format_link_preview(&preview(None, Some(&long)));
        assert!(
            line.contains(&format!("— {}… (", "d".repeat(120))),
            "{line}"
        );
    }

    #[test]
    fn a_link_description_of_wide_characters_is_cut_on_a_character() {
        // 61 two-byte characters: byte 120 falls between characters.
        let wide = "é".repeat(61);
        let line = format_link_preview(&preview(None, Some(&wide)));
        assert!(line.contains(&format!("— {}… (", "é".repeat(60))), "{line}");
    }

    fn media(content_type: &str, url: &str) -> MediaAttachment {
        MediaAttachment {
            content_type: content_type.to_string(),
            url: url.to_string(),
            alt: None,
            width: None,
            height: None,
            blurhash: None,
            size: None,
            filename: None,
        }
    }

    #[test]
    fn media_is_marked_by_what_kind_of_thing_it_is() {
        let icon = |ct: &str, url: &str| {
            format_media_display(&media(ct, url))
                .chars()
                .next()
                .unwrap()
        };
        assert_eq!(icon("image/png", "https://x.test/a"), '🖼');
        assert_eq!(icon("video/mp4", "https://x.test/a"), '🎬');
        assert_eq!(icon("audio/ogg", "https://x.test/a"), '🎵');
        assert_eq!(icon("application/pdf", "https://x.test/a"), '📎');
        // An undeclared type is judged by the URL, as the SDK does.
        assert_eq!(
            icon("application/octet-stream", "https://x.test/cat.png"),
            '🖼'
        );
        assert_eq!(
            icon("application/octet-stream", "https://x.test/blob"),
            '📎'
        );
    }

    #[test]
    fn media_with_nothing_but_a_url_shows_its_type_and_url() {
        assert_eq!(
            format_media_display(&media("audio/ogg", "https://x.test/a.ogg")),
            "🎵 [audio/ogg] https://x.test/a.ogg"
        );
    }

    #[test]
    fn media_details_appear_in_order_with_the_url_last() {
        let mut m = media("image/png", "https://x.test/a.png");
        m.alt = Some("a cat".to_string());
        m.width = Some(640);
        m.height = Some(480);
        m.size = Some(2048);
        assert_eq!(
            format_media_display(&m),
            "🖼 [image/png] a cat 640×480 2.0KB https://x.test/a.png"
        );
    }

    #[test]
    fn media_dimensions_need_both_sides() {
        let mut m = media("image/png", "https://x.test/a.png");
        m.width = Some(640);
        assert_eq!(
            format_media_display(&m),
            "🖼 [image/png] https://x.test/a.png"
        );
        m.width = None;
        m.height = Some(480);
        assert_eq!(
            format_media_display(&m),
            "🖼 [image/png] https://x.test/a.png"
        );
    }

    #[test]
    fn a_server_time_tag_gives_its_exact_instant() {
        let at = tags(&[("time", "2024-01-01T00:00:00Z")]);
        assert_eq!(parse_timestamp_ms(&at), 1_704_067_200_000);
        let with_millis = tags(&[("time", "2024-01-01T00:00:00.250Z")]);
        assert_eq!(parse_timestamp_ms(&with_millis), 1_704_067_200_250);
        let offset = tags(&[("time", "2024-01-01T01:00:00+01:00")]);
        assert_eq!(parse_timestamp_ms(&offset), 1_704_067_200_000);
    }

    #[test]
    fn a_missing_or_garbled_time_tag_falls_back_to_now() {
        for t in [
            tags(&[]),
            tags(&[("time", "yesterday")]),
            tags(&[("time", "")]),
        ] {
            let before = chrono::Local::now().timestamp_millis();
            let got = parse_timestamp_ms(&t);
            let after = chrono::Local::now().timestamp_millis();
            assert!(
                (before..=after).contains(&got),
                "{got} not in {before}..={after}"
            );
        }
    }

    #[test]
    fn the_displayed_time_is_the_same_instant_whatever_offset_it_was_sent_in() {
        let utc = format_timestamp(&tags(&[("time", "2024-06-01T12:00:00Z")]));
        let offset = format_timestamp(&tags(&[("time", "2024-06-01T14:00:00+02:00")]));
        let later = format_timestamp(&tags(&[("time", "2024-06-01T12:00:01Z")]));
        assert_eq!(utc, offset);
        assert_ne!(utc, later);
        assert_eq!(utc.len(), 8, "{utc}");
        assert_eq!(utc.matches(':').count(), 2, "{utc}");
    }

    fn completing(nicks: &[&str], text: &str, cursor: usize) -> App {
        let mut app = App::new("me", false);
        let mut room = Buffer::new("#room");
        room.nicks = nicks.iter().map(|n| n.to_string()).collect();
        app.buffers.insert("#room".to_string(), room);
        app.active_buffer = "#room".to_string();
        app.editor.text = text.to_string();
        app.editor.cursor = cursor;
        try_nick_complete(&mut app);
        app
    }

    #[test]
    fn a_nick_at_the_start_of_the_line_completes_with_a_colon() {
        let app = completing(&["alice", "bob"], "al", 2);
        assert_eq!(app.editor.text, "alice: ");
        assert_eq!(app.editor.cursor, 7);
    }

    #[test]
    fn a_nick_mid_line_completes_with_a_space_and_keeps_the_rest() {
        let app = completing(&["alice"], "hi al there", 5);
        assert_eq!(app.editor.text, "hi alice  there");
        assert_eq!(app.editor.cursor, 9);
    }

    #[test]
    fn nick_completion_ignores_case_and_status_prefixes() {
        let app = completing(&["@Alice", "+bob"], "AL", 2);
        assert_eq!(app.editor.text, "Alice: ");
        let app = completing(&["@Alice", "+bob"], "b", 1);
        assert_eq!(app.editor.text, "bob: ");
    }

    #[test]
    fn nick_completion_takes_the_first_nick_that_matches() {
        let app = completing(&["alex", "alice"], "al", 2);
        assert_eq!(app.editor.text, "alex: ");
    }

    #[test]
    fn nick_completion_leaves_the_line_alone_when_nothing_fits() {
        let none = completing(&["alice"], "zed", 3);
        assert_eq!((none.editor.text.as_str(), none.editor.cursor), ("zed", 3));
        // Nothing typed since the last space: no fragment to complete.
        let empty = completing(&["alice"], "hi ", 3);
        assert_eq!(
            (empty.editor.text.as_str(), empty.editor.cursor),
            ("hi ", 3)
        );
        let blank = completing(&["alice"], "", 0);
        assert_eq!(blank.editor.text, "");
    }

    #[test]
    fn nick_completion_only_looks_before_the_cursor() {
        let app = completing(&["alice"], "al zed", 2);
        assert_eq!(app.editor.text, "alice:  zed");
    }

    #[test]
    fn nick_completion_does_nothing_without_a_buffer_to_take_nicks_from() {
        let mut app = App::new("me", false);
        app.active_buffer = "#gone".to_string();
        app.editor.text = "al".to_string();
        app.editor.cursor = 2;
        try_nick_complete(&mut app);
        assert_eq!(app.editor.text, "al");
    }

    #[test]
    fn nick_completion_handles_wide_characters_before_the_fragment() {
        let app = completing(&["alice"], "é al", "é al".len());
        assert_eq!(app.editor.text, "é alice ");
    }
}
