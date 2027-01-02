//! RDP server lifecycle: build the IronRDP server(s), run the accept loop on a dedicated
//! thread, stop it.
//!
//! We run our own accept loop (mirroring `RdpServer::run` in ironrdp-server 0.13) so that:
//! bind errors are reported synchronously by [`start`]; the real port is known even for
//! port 0; the LAN-only/lockout policy runs before any handshake; and stopping works whether
//! or not a client is connected.
//!
//! **Single active session, concurrent handshakes.** Every accepted TCP connection gets its
//! own task, its own `RdpServer`, and its own session hubs (video/audio/clipboard), so a slow
//! or stuck handshake never blocks newer connections. A connection only becomes the active
//! session after it has authenticated and negotiated capabilities; at that moment the
//! previous active session (if any) is torn down and its task cancelled. Unauthenticated or
//! failed connections never disturb the active session. The host-facing [`VideoHub`],
//! [`AudioHub`] and [`ClipboardHub`] are stable handles that always point at the active
//! session's state.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ironrdp_server::{Credentials, RdpServer, is_authentication_failure};
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

use crate::Result;
use crate::access::{AccessPolicy, ConnectionId, FailureKind, FinishOutcome, SessionTracker};
use crate::audio::{AudioHub, AudioSession, SoundFactory};
use crate::clipboard::{ClipboardFactory, ClipboardHub, ClipboardSession};
use crate::display::TestPatternDisplay;
use crate::events::{CoreEvent, EventSink};
use crate::gfx::GfxFactory;
use crate::input::{InputForwarder, InputSink};
use crate::pointer::PointerHub;
use crate::tls::TlsIdentity;
use crate::video::{VideoHub, VideoSession};

/// How long a cancelled connection task may take to unwind before we stop waiting for it.
const CANCEL_GRACE: Duration = Duration::from_millis(500);

/// Everything needed to start a server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind: SocketAddr,
    /// NLA account name (matched exactly; the client's domain, if any, is accepted as sent).
    pub username: String,
    pub password: String,
    pub identity: TlsIdentity,
    /// Who may connect (LAN-only, allowlist); lockout is always on.
    pub policy: AccessPolicy,
}

/// Per-connection state: created before the handshake starts and kept isolated from the
/// active session until this connection authenticates.
struct SessionHubs {
    video: Arc<VideoSession>,
    audio: Arc<AudioSession>,
    clipboard: Arc<ClipboardSession>,
}

impl SessionHubs {
    /// Stops the session's streams. Idempotent: safe to call again when the task unwinds
    /// after a replacement already cleaned it up.
    fn cleanup(&self, connection: ConnectionId, pointer: &PointerHub) {
        self.video.session_ended();
        self.audio.stop();
        self.clipboard.session_ended();
        pointer.detach(connection);
    }
}

struct SessionEntry {
    peer: SocketAddr,
    hubs: Arc<SessionHubs>,
    /// Signals the connection task to stop (set to `true` when replaced/disconnected).
    cancel: Option<watch::Sender<bool>>,
    /// Authenticated and promoted to active.
    authenticated: bool,
    /// Replaced by a newer authenticated connection (already cleaned up and announced).
    replaced: bool,
}

struct SharedInner {
    sessions: HashMap<ConnectionId, SessionEntry>,
    active: Option<ConnectionId>,
}

/// State shared by the accept loop, connection tasks and [`ServerHandle`].
struct Shared {
    sink: EventSink,
    local_hint: SocketAddr,
    input: InputSink,
    video: Arc<VideoHub>,
    audio: Arc<AudioHub>,
    clipboard: Arc<ClipboardHub>,
    pointer: Arc<PointerHub>,
    tracker: Arc<SessionTracker>,
    credentials: Mutex<Credentials>,
    inner: Mutex<SharedInner>,
    /// Serializes promotion and teardown so event order is deterministic
    /// (`VideoStop`/`AudioStop` → `ClientDisconnected(old)` → `ClientConnected(new)`).
    gate: Mutex<()>,
}

impl Shared {
    fn lock_inner(&self) -> std::sync::MutexGuard<'_, SharedInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn gate(&self) -> std::sync::MutexGuard<'_, ()> {
        self.gate.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_authenticated(&self, conn: ConnectionId) -> bool {
        self.lock_inner()
            .sessions
            .get(&conn)
            .is_some_and(|e| e.authenticated)
    }

    /// Promotes an authenticated connection to the single active session, tearing down and
    /// cancelling the previous one. Idempotent for the same connection.
    fn promote(self: &Arc<Self>, conn: ConnectionId) {
        let _gate = self.gate();

        let (new_hubs, previous) = {
            let mut inner = self.lock_inner();
            let Some(entry) = inner.sessions.get_mut(&conn) else {
                return;
            };
            if entry.authenticated {
                return;
            }
            entry.authenticated = true;
            let new_hubs = Arc::clone(&entry.hubs);
            let previous_id = inner.active.replace(conn);
            let previous = previous_id.filter(|&old| old != conn).and_then(|old| {
                let old_entry = inner.sessions.get_mut(&old)?;
                old_entry.replaced = true;
                Some((
                    old,
                    Arc::clone(&old_entry.hubs),
                    old_entry.cancel.take(),
                    old_entry.peer,
                ))
            });
            (new_hubs, previous)
        };

        // Register the promotion with the access tracker first (removes the old active
        // session from its table so its task can no longer emit a disconnect event).
        let tracker_previous = self.tracker.take_for_replacement(conn);

        if let Some((old_id, old_hubs, old_cancel, old_peer)) = previous {
            // Tear down the old session's streams before the host hears about the new one.
            old_hubs.cleanup(old_id, &self.pointer);
            if let Some(cancel) = old_cancel {
                let _ = cancel.send(true);
            }
            self.tracker.replaced(conn, old_peer);
        }

        // From here on the host's stable handles reach the new session.
        self.video.set_current(Arc::clone(&new_hubs.video));
        self.audio.set_current(Arc::clone(&new_hubs.audio));
        self.clipboard.set_current(Arc::clone(&new_hubs.clipboard));
        let _ = tracker_previous;
        self.tracker.connected(conn);
    }

    /// Called by the per-connection guard when its task ends (for any reason).
    fn finish(
        &self,
        conn: ConnectionId,
        _peer: SocketAddr,
        hubs: &Arc<SessionHubs>,
        outcome: FinishOutcome,
    ) {
        let _gate = self.gate();
        let entry = {
            let mut inner = self.lock_inner();
            if inner.active == Some(conn) {
                inner.active = None;
            }
            inner.sessions.remove(&conn)
        };
        let replaced = entry.as_ref().is_some_and(|e| e.replaced);
        // Always run cleanup: for the active session this emits VideoStop/AudioStop before
        // ClientDisconnected; for a failed candidate it is a no-op; for a replaced session
        // it is idempotent.
        hubs.cleanup(conn, &self.pointer);
        if replaced {
            // Old session was already announced when the new connection replaced it.
            return;
        }
        self.video.clear_if(&hubs.video);
        self.audio.clear_if(&hubs.audio);
        self.clipboard.clear_if(&hubs.clipboard);
        let outcome = if entry.as_ref().is_some_and(|e| e.authenticated) {
            match outcome {
                FinishOutcome::Session { error } => FinishOutcome::Session { error },
                FinishOutcome::BeforeSession { error, .. } => FinishOutcome::Session {
                    error: Some(error),
                },
            }
        } else {
            outcome
        };
        self.tracker.finished(conn, outcome);
    }

    fn cancel_all(&self) {
        let inner = self.lock_inner();
        for entry in inner.sessions.values() {
            if let Some(cancel) = &entry.cancel {
                let _ = cancel.send(true);
            }
        }
    }

    fn has_sessions(&self) -> bool {
        !self.lock_inner().sessions.is_empty()
    }

    fn disconnect_active(&self) -> bool {
        let inner = self.lock_inner();
        let Some(active) = inner.active else {
            return false;
        };
        let Some(entry) = inner.sessions.get(&active) else {
            return false;
        };
        match &entry.cancel {
            Some(cancel) => cancel.send(true).is_ok(),
            None => false,
        }
    }
}

/// A running server. Dropping it stops the server.
pub struct ServerHandle {
    shared: Arc<Shared>,
    /// Ends our accept loop.
    shutdown: watch::Sender<bool>,
    thread: Option<JoinHandle<()>>,
    local_addr: SocketAddr,
}

impl ServerHandle {
    /// Where the host submits system audio.
    pub fn audio(&self) -> &Arc<AudioHub> {
        &self.shared.audio
    }

    /// Clipboard relay to the client.
    pub fn clipboard(&self) -> &Arc<ClipboardHub> {
        &self.shared.clipboard
    }

    /// Ends the current session, if any; the server keeps listening.
    pub fn disconnect_client(&self) -> bool {
        self.shared.disconnect_active()
    }

    /// Replaces the NLA credentials; takes effect for the next connection.
    pub fn set_credentials(&self, username: String, password: String) {
        *self
            .shared
            .credentials
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Credentials {
            username,
            password,
            domain: None,
        };
    }

    /// Where the host publishes cursor shapes.
    /// Publishes the pointer position (session coordinates) to the active client.
    /// See `PointerHub::set_position` — this is the low-latency cursor echo path.
    pub fn pointer_position(&self, x: u16, y: u16) {
        self.shared.pointer.set_position(x, y);
    }

    pub fn pointer(&self) -> &Arc<PointerHub> {
        &self.shared.pointer
    }

    /// Where the host submits encoded video.
    pub fn video(&self) -> &Arc<VideoHub> {
        &self.shared.video
    }

    /// The bound listen address (with the real port if `bind` used port 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Disconnects any client, stops listening and waits for the server thread to exit.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = self.shutdown.send(true);
            self.shared.cancel_all();
            if thread.join().is_err() {
                error!("RDP server thread panicked");
            }
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn promote_callback(shared: &Arc<Shared>, conn: ConnectionId) -> Arc<dyn Fn() + Send + Sync> {
    let weak = Arc::downgrade(shared);
    Arc::new(move || {
        if let Some(shared) = weak.upgrade() {
            shared.promote(conn);
        }
    })
}

/// Runs one TCP connection in its own task: fresh `RdpServer`, fresh session hubs, and a
/// cancellation branch so a newer authenticated connection (or the host) can stop it even if
/// it is stuck mid-handshake or mid-session.
async fn handle_connection(
    shared: Arc<Shared>,
    conn_id: ConnectionId,
    peer: SocketAddr,
    stream: TcpStream,
    acceptor: TlsAcceptor,
    public_key: Vec<u8>,
) {
    let hubs = Arc::new(SessionHubs {
        video: shared.video.session(),
        audio: shared.audio.session(),
        clipboard: shared.clipboard.session(),
    });
    hubs.audio.bind_video(&hubs.video);
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    {
        let mut inner = shared.lock_inner();
        inner.sessions.insert(
            conn_id,
            SessionEntry {
                peer,
                hubs: Arc::clone(&hubs),
                cancel: Some(cancel_tx),
                authenticated: false,
                replaced: false,
            },
        );
    }

    let mut guard = ConnectionGuard {
        shared: Arc::clone(&shared),
        conn_id,
        peer,
        hubs: Arc::clone(&hubs),
        outcome: None,
    };

    let promote = promote_callback(&shared, conn_id);
    let credentials = shared
        .credentials
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    let mut server = RdpServer::builder()
        .with_addr(shared.local_hint)
        .with_hybrid(acceptor, public_key)
        .with_input_handler(InputForwarder::new(Arc::clone(&shared.input)))
        .with_display_handler(TestPatternDisplay::new(
            conn_id,
            Arc::clone(&promote),
            Arc::clone(&hubs.video),
            Arc::clone(&shared.pointer),
        ))
        .with_display_suppressed_handle(Arc::clone(&hubs.video.suppressed))
        .with_honor_client_desktop_size(true)
        .with_gfx_factory(Some(Box::new(GfxFactory::new(Arc::clone(&hubs.video)))))
        .with_sound_factory(Some(Box::new(SoundFactory::new(Arc::clone(&hubs.audio)))))
        .with_cliprdr_factory(Some(Box::new(ClipboardFactory::new(Arc::clone(
            &hubs.clipboard,
        )))))
        .with_authenticated_handler(Some(Arc::clone(&promote)))
        .build();
    server.set_credentials(Some(credentials));

    let result = tokio::select! {
        biased;
        _ = cancel_rx.wait_for(|cancelled| *cancelled) => None,
        result = server.run_tcp_connection(stream) => Some(result),
    };

    let authenticated = guard.shared.is_authenticated(conn_id);
    let outcome = match result {
        Some(Ok(())) => FinishOutcome::Session { error: None },
        Some(Err(e)) => {
            let detail = format!("{e:#}");
            if authenticated {
                FinishOutcome::Session {
                    error: Some(detail),
                }
            } else {
                let kind = if is_authentication_failure(&e) {
                    FailureKind::Authentication
                } else {
                    FailureKind::Other
                };
                FinishOutcome::BeforeSession {
                    error: detail,
                    kind,
                }
            }
        }
        None => {
            // Cancelled: replaced by a newer session or disconnected by the host.
            if authenticated {
                FinishOutcome::Session { error: None }
            } else {
                FinishOutcome::BeforeSession {
                    error: "cancelled before authentication".to_owned(),
                    kind: FailureKind::Other,
                }
            }
        }
    };
    guard.outcome = Some(outcome);
    drop(guard);
}

/// Reports a finished connection when its task exits, unwinds or is cancelled (the task
/// future is dropped when the runtime shuts down).
struct ConnectionGuard {
    shared: Arc<Shared>,
    conn_id: ConnectionId,
    peer: SocketAddr,
    hubs: Arc<SessionHubs>,
    outcome: Option<FinishOutcome>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let outcome = self.outcome.take().unwrap_or_else(|| {
            if self.shared.is_authenticated(self.conn_id) {
                FinishOutcome::Session {
                    error: Some("connection task ended unexpectedly".to_owned()),
                }
            } else {
                FinishOutcome::BeforeSession {
                    error: "connection task ended unexpectedly".to_owned(),
                    kind: FailureKind::Other,
                }
            }
        });
        self.shared
            .finish(self.conn_id, self.peer, &self.hubs, outcome);
    }
}

/// Starts the server. Returns once the listener is bound; events arrive on `sink`.
/// Input events arrive on `input`, on a server thread.
pub fn start(config: ServerConfig, sink: EventSink, input: InputSink) -> Result<ServerHandle> {
    let acceptor = config.identity.acceptor()?;
    let public_key = config.identity.public_key()?;

    let listener = std::net::TcpListener::bind(config.bind)?;
    listener.set_nonblocking(true)?;
    let local_addr = listener.local_addr()?;

    // Experimental reliable tunnel (MS-RDPEMT): RDPUDP2 v3 with stream TLS on the
    // same UDP port number and with the same certificate as the main TCP session.
    //
    // OPT-IN (CLAWRDP_RDP_UDP=1): the listener is passive, but the whole UDP
    // feature set stays off by default after the 2026-12-27 white-screen incident
    // (see vendor/ironrdp-server/src/server.rs). Nothing dials this port unless we
    // send a Multitransport Request, which is gated the same way.
    if std::env::var("CLAWRDP_RDP_UDP").as_deref() == Ok("1") {
        if let Err(e) = ironrdp_server::udp_transport::TunnelServer::spawn(
            local_addr.port(),
            config.identity.cert_der.clone(),
            config.identity.key_pkcs8_der.clone(),
        ) {
            warn!(error = %e, "UDP tunnel listener failed to start; continuing TCP-only");
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("clawrdp-rdp-worker")
        .enable_all()
        .build()?;

    let tracker = Arc::new(SessionTracker::new(config.policy, sink.clone()));
    let video = Arc::new(VideoHub::new(sink.clone()));
    let pointer = Arc::new(PointerHub::default());
    let audio = Arc::new(AudioHub::new(sink.clone()));
    let clipboard = Arc::new(ClipboardHub::new(sink.clone()));
    let shared = Arc::new(Shared {
        sink,
        local_hint: local_addr,
        input,
        video,
        audio,
        clipboard,
        pointer,
        tracker,
        credentials: Mutex::new(Credentials {
            username: config.username,
            password: config.password,
            domain: None,
        }),
        inner: Mutex::new(SharedInner {
            sessions: HashMap::new(),
            active: None,
        }),
        gate: Mutex::new(()),
    });
    let (shutdown, mut shutdown_rx) = watch::channel(false);

    let thread_shared = Arc::clone(&shared);
    let thread = std::thread::Builder::new()
        .name("clawrdp-rdp".to_owned())
        .spawn(move || {
            let shared = thread_shared;
            runtime.block_on(async move {
                // RdpServer's session loop holds non-Send state (`Rc` shared writer), so
                // connection tasks run on a LocalSet driven by this server thread. They
                // still interleave concurrently at every await, which is all handshakes
                // and the session loops need.
                let local = tokio::task::LocalSet::new();
                local.run_until(async move {
                let listener = match TcpListener::from_std(listener) {
                    Ok(l) => l,
                    Err(e) => {
                        (shared.sink)(CoreEvent::Error(format!("listener: {e}")));
                        (shared.sink)(CoreEvent::Stopped);
                        return;
                    }
                };
                info!(%local_addr, "RDP server listening");
                (shared.sink)(CoreEvent::Listening(local_addr));

                loop {
                    let (stream, peer) = tokio::select! {
                        _ = shutdown_rx.wait_for(|stop| *stop) => break,
                        accepted = listener.accept() => match accepted {
                            Ok(a) => a,
                            Err(e) => {
                                // Errors like EMFILE repeat immediately; back off instead of spinning.
                                warn!(error = %e, "accept failed");
                                tokio::time::sleep(Duration::from_millis(100)).await;
                                continue;
                            }
                        },
                    };
                    let Some(conn_id) = shared.tracker.accept(peer) else {
                        continue;
                    };
                    if let Err(e) = stream.set_nodelay(true) {
                        warn!(%peer, error = %e, "TCP_NODELAY failed; latency may suffer");
                    }
                    let conn_shared = Arc::clone(&shared);
                    let acceptor = acceptor.clone();
                    let key = public_key.clone();
                    tokio::task::spawn_local(async move {
                        handle_connection(conn_shared, conn_id, peer, stream, acceptor, key).await;
                    });
                }

                // Cancel any remaining connection tasks and give them a moment to unwind so
                // their final events (VideoStop / ClientDisconnected) precede `Stopped`.
                shared.cancel_all();
                let deadline = Instant::now() + CANCEL_GRACE;
                while shared.has_sessions() && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                info!("RDP server stopped");
                (shared.sink)(CoreEvent::Stopped);
                }).await;
            });
            // Don't let a stuck session task block process shutdown forever.
            runtime.shutdown_timeout(Duration::from_secs(2));
        })?;

    Ok(ServerHandle {
        shared,
        shutdown,
        thread: Some(thread),
        local_addr,
    })
}
