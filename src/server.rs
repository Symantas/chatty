// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The relay server.
//!
//! The relay's only job is to pass sealed envelopes between friends who are
//! online. It never sees plaintext or session keys; at most it learns *who*
//! talks to *whom* and *when* (metadata).
//!
//! Defences built in:
//!
//! * Login is a challenge-response signature over the relay's own name, so
//!   nobody can use your username without your private key, and a signature
//!   made for one relay is useless on another. An optional allowlist restricts
//!   the relay to known friends' keys.
//! * Every connection has login and idle timeouts, a message rate limit, and
//!   the server caps the number of simultaneous connections. The caps are
//!   checked before the TLS handshake, which must finish within the login timeout.
//! * Each client has an outbound queue with its own writer task, bounded in
//!   bytes. A client that stops reading is disconnected instead of blocking
//!   everyone else or filling the relay's memory.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use crate::client::Contacts;
use crate::crypto::{random_bytes, PublicIdentity};
use crate::logging::{Level, Log};
use crate::protocol::{
    auth_payload, check_server_name, frame, FrameReader, FrameWriter, Message, ProtocolError, MAX_FRAME, MAX_LOGIN_FRAME, PROTOCOL_VERSION,
};

/// Per client: room for the file parts a sender may have in flight to it
/// (see `client::Options::file_window`), several senders at once, and chat.
pub const MAX_QUEUE_BYTES: usize = 8 * 1024 * 1024;
/// All clients' queues together: what the relay may hold in memory, however
/// many clients stop reading.
pub const MAX_TOTAL_QUEUE_BYTES: usize = 256 * 1024 * 1024;

/// Told who was turned away for not being a member, with the key they proved
/// they hold: the operator can let them in (after comparing safety numbers)
/// without asking for their invite code.
pub type OnRefused = Arc<dyn Fn(&str, PublicIdentity) + Send + Sync>;

/// For tests: a malicious relay. Sees each routed message with its
/// authenticated sender, and returns what to route instead (None: drop it).
#[doc(hidden)]
pub type Meddler = Arc<dyn Fn(&str, Message) -> Option<Message> + Send + Sync>;

/// Allows `rate` events per second on average, with bursts up to `burst`.
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(rate: f64, burst: u32) -> TokenBucket {
        TokenBucket { rate, burst: burst as f64, tokens: burst as f64, last: Instant::now() }
    }

    pub fn allow(&mut self) -> bool {
        self.allow_at(Instant::now())
    }

    pub fn allow_at(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = self.burst.min(self.tokens + elapsed * self.rate);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_connections: usize,
    pub max_per_ip: usize,
    /// Usernames remembered without an allowlist.
    pub max_users: usize,
    pub login_timeout: Duration,
    pub idle_timeout: Duration,
    pub rate: f64,
    pub burst: u32,
    pub max_queue_bytes: usize,
    pub max_total_queue_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_connections: 100,
            max_per_ip: 10,
            max_users: 1000,
            login_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(600),
            // Clients pace their files to stay under this (client::Options::file_rate).
            rate: 200.0,
            burst: 400,
            max_queue_bytes: MAX_QUEUE_BYTES,
            max_total_queue_bytes: MAX_TOTAL_QUEUE_BYTES,
        }
    }
}

/// The relay's name is not a valid one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidName(pub String);

impl fmt::Display for InvalidName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid relay name '{}': use its lowercase hostname or IP", self.0)
    }
}

impl std::error::Error for InvalidName {}

/// Login failed; the message is safe to show to the client. `log_as` is what
/// the operator's log says instead, when that differs.
struct LoginRefused {
    reason: String,
    log_as: Option<String>,
}

impl LoginRefused {
    fn new(reason: &str) -> LoginRefused {
        LoginRefused { reason: reason.to_owned(), log_as: None }
    }
}

enum Failure {
    Refused(LoginRefused),
    Ended(ProtocolError),
}

impl From<ProtocolError> for Failure {
    fn from(e: ProtocolError) -> Self {
        Failure::Ended(e)
    }
}

// --- one client ---------------------------------------------------------------------------

enum Out {
    Frame(Vec<u8>),
    /// Flush what is queued, then close.
    Close,
}

/// An authenticated client: an outbound queue drained by one writer task.
///
/// All messages to the client go through `deliver`, so writes never interleave,
/// and a client that cannot keep up is dropped rather than slowing the server.
/// The queue is bounded by the encoded size of what it holds, not by a message
/// count: frames vary from a few bytes to 512 KiB, so only a byte budget really
/// caps the memory each client can pin. A budget shared by all clients caps the
/// relay's.
struct ClientHandle {
    username: String,
    queue: mpsc::UnboundedSender<Out>,
    queued: AtomicUsize,
    max_queue_bytes: usize,
    /// Bytes queued for all clients, and the most allowed.
    total: Arc<AtomicUsize>,
    max_total: usize,
    dropped: AtomicBool,
    /// Ends the connection at once: its writer and its reader.
    kill: watch::Sender<bool>,
    log: Log,
}

impl ClientHandle {
    /// Queue a message. Returns false if the client is gone or too slow.
    fn deliver(&self, message: &Message) -> bool {
        if self.dropped.load(Ordering::SeqCst) {
            return false;
        }
        let Ok(bytes) = frame(message) else { return false };
        let size = bytes.len();
        if !reserve(&self.queued, size, self.max_queue_bytes) {
            (self.log)(Level::Warning, &format!("dropping {}: not reading its messages", self.username));
            self.close_now();
            return false;
        }
        if !reserve(&self.total, size, self.max_total) {
            // The relay is full: this message bounces (the sender is told), the client stays.
            self.queued.fetch_sub(size, Ordering::SeqCst);
            (self.log)(Level::Warning, &format!("relay memory full: not delivering to {}", self.username));
            return false;
        }
        if self.queue.send(Out::Frame(bytes)).is_err() {
            self.close_now();
            return false;
        }
        true
    }

    /// Close immediately, discarding anything still queued.
    fn close_now(&self) {
        self.dropped.store(true, Ordering::SeqCst);
        let _ = self.kill.send(true);
    }

    /// Send whatever is queued (bounded by a timeout), then close.
    async fn stop(&self, writer: &mut Option<JoinHandle<()>>, flush_timeout: Duration) {
        if !self.dropped.swap(true, Ordering::SeqCst) {
            let _ = self.queue.send(Out::Close);
            if let Some(task) = writer.as_mut() {
                if tokio::time::timeout(flush_timeout, task).await.is_ok() {
                    *writer = None; // finished: it must not be awaited again
                }
            }
        }
        self.close_now();
        if let Some(task) = writer.take() {
            let _ = task.await;
        }
    }
}

impl Drop for ClientHandle {
    /// What was never written no longer takes a share of the relay's budget.
    fn drop(&mut self) {
        self.total.fetch_sub(*self.queued.get_mut(), Ordering::SeqCst);
    }
}

/// Adds `size` to `counter` unless that would take it past `max`, in one
/// step: two senders delivering at once must not both see room for one frame
/// and together go over the budget.
fn reserve(counter: &AtomicUsize, size: usize, max: usize) -> bool {
    let mut current = counter.load(Ordering::SeqCst);
    loop {
        let Some(next) = current.checked_add(size).filter(|next| *next <= max) else { return false };
        match counter.compare_exchange_weak(current, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

async fn write_loop<W: AsyncWrite + Unpin>(
    mut writer: FrameWriter<W>,
    mut queue: mpsc::UnboundedReceiver<Out>,
    handle: Arc<ClientHandle>,
    mut kill: watch::Receiver<bool>,
) {
    loop {
        let item = tokio::select! {
            biased;
            _ = until_set(&mut kill) => break,
            item = queue.recv() => item,
        };
        let Some(Out::Frame(bytes)) = item else { break };
        handle.queued.fetch_sub(bytes.len(), Ordering::SeqCst);
        handle.total.fetch_sub(bytes.len(), Ordering::SeqCst);
        let sent = tokio::select! {
            biased;
            _ = until_set(&mut kill) => break,
            sent = writer.send_frame(&bytes) => sent,
        };
        if sent.is_err() {
            // A dead writer must not leave the client looking reachable, or
            // later messages would vanish without senders being told.
            handle.close_now();
            break;
        }
    }
    writer.close().await;
}

// --- the server -----------------------------------------------------------------------

struct State {
    /// username -> key (no allowlist)
    known: HashMap<String, PublicIdentity>,
    online: HashMap<String, Arc<ClientHandle>>,
    connections: usize,
    per_ip: HashMap<IpAddr, usize>,
}

struct Shared {
    /// Bytes queued for all clients (see `ClientHandle`).
    queued: Arc<AtomicUsize>,
    name: String,
    /// None: anyone. May change while the relay runs.
    members: Option<Arc<dyn Contacts>>,
    on_refused: Option<OnRefused>,
    limits: Limits,
    tls: Option<TlsAcceptor>,
    log: Log,
    meddle: Option<Meddler>,
    state: Mutex<State>,
    /// Signalled when the last connection has ended.
    idle: Notify,
}

/// A running relay. It stops when `stop` is called.
pub struct RelayServer {
    pub name: String,
    port: u16,
    shared: Arc<Shared>,
    shutdown: watch::Sender<bool>,
    accepting: Option<JoinHandle<()>>,
}

pub struct RelayConfig {
    /// The address clients dial; they sign logins for it.
    pub name: String,
    pub members: Option<Arc<dyn Contacts>>,
    pub on_refused: Option<OnRefused>,
    pub limits: Limits,
    /// None: no TLS (only for tests on this computer).
    pub tls: Option<Arc<ServerConfig>>,
    pub log: Log,
    #[doc(hidden)]
    pub meddle: Option<Meddler>,
}

impl RelayConfig {
    pub fn new(name: &str, tls: Option<Arc<ServerConfig>>, log: Log) -> RelayConfig {
        RelayConfig { name: name.to_owned(), members: None, on_refused: None, limits: Limits::default(), tls, log, meddle: None }
    }
}

/// Why the relay did not start.
#[derive(Debug)]
pub enum StartError {
    Name(InvalidName),
    Io(io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Name(e) => e.fmt(f),
            StartError::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for StartError {}

impl RelayServer {
    /// Listen on `host:port` (port 0: any free port) and serve in the background.
    pub async fn start(config: RelayConfig, host: &str, port: u16) -> Result<RelayServer, StartError> {
        if check_server_name("name", &config.name).is_err() {
            return Err(StartError::Name(InvalidName(config.name)));
        }
        let listener = TcpListener::bind((host, port)).await.map_err(StartError::Io)?;
        let port = listener.local_addr().map_err(StartError::Io)?.port();
        let shared = Arc::new(Shared {
            queued: Arc::new(AtomicUsize::new(0)),
            name: config.name.clone(),
            members: config.members,
            on_refused: config.on_refused,
            limits: config.limits,
            tls: config.tls.map(TlsAcceptor::from),
            log: config.log,
            meddle: config.meddle,
            state: Mutex::new(State { known: HashMap::new(), online: HashMap::new(), connections: 0, per_ip: HashMap::new() }),
            idle: Notify::new(),
        });
        (shared.log)(Level::Info, &format!("relay listening on {host}:{port}"));
        let (shutdown, stopping) = watch::channel(false);
        let accepting = tokio::spawn(accept_loop(listener, shared.clone(), stopping));
        Ok(RelayServer { name: config.name, port, shared, shutdown, accepting: Some(accepting) })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn is_online(&self, username: &str) -> bool {
        self.shared.state.lock().unwrap().online.contains_key(username)
    }

    /// For tests: route `message` as if `sender` (who must be online) sent it.
    #[doc(hidden)]
    pub fn inject(&self, sender: &str, message: &Message) {
        let handle = self.shared.state.lock().unwrap().online.get(sender).cloned();
        if let Some(handle) = handle {
            deliver_routed(&self.shared, &handle, message);
        }
    }

    /// Wait until the relay stops (it does not on its own: only `stop` ends it).
    pub async fn serve_forever(&self) {
        let mut stopping = self.shutdown.subscribe();
        until_set(&mut stopping).await;
    }

    /// Stop accepting, close every connection, and wait (briefly) for them to end.
    pub async fn stop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.accepting.take() {
            let _ = task.await;
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let idle = self.shared.idle.notified();
            if self.shared.state.lock().unwrap().connections == 0 {
                break;
            }
            if tokio::time::timeout_at(deadline, idle).await.is_err() {
                break;
            }
        }
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    loop {
        let accepted = tokio::select! {
            _ = until_set(&mut stopping) => return,
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok((tcp, peer)) => {
                let (shared, stopping) = (shared.clone(), stopping.clone());
                tokio::spawn(async move { handle_connection(shared, tcp, peer, stopping).await });
            }
            Err(e) => {
                (shared.log)(Level::Debug, &format!("accept failed: {e}"));
                tokio::time::sleep(Duration::from_millis(50)).await; // e.g. out of file descriptors
            }
        }
    }
}

/// Counts a connection while it lives.
struct Slot {
    shared: Arc<Shared>,
    ip: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock().unwrap();
        state.connections -= 1;
        if let Some(count) = state.per_ip.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                state.per_ip.remove(&self.ip);
            }
        }
        if state.connections == 0 {
            self.shared.idle.notify_waiters();
        }
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

async fn handle_connection(shared: Arc<Shared>, tcp: TcpStream, peer: SocketAddr, mut stopping: watch::Receiver<bool>) {
    let ip = peer.ip().to_canonical();
    // Caps stop one host from holding every slot with idle, never-logged-in sockets.
    let _slot = {
        let mut state = shared.state.lock().unwrap();
        let from_ip = state.per_ip.get(&ip).copied().unwrap_or(0);
        if state.connections >= shared.limits.max_connections || from_ip >= shared.limits.max_per_ip {
            drop(state);
            (shared.log)(Level::Warning, &format!("refusing connection from {ip}: too many connections"));
            return;
        }
        state.connections += 1;
        state.per_ip.insert(ip, from_ip + 1);
        Slot { shared: shared.clone(), ip }
    };
    let _ = tcp.set_nodelay(true);
    let stream: Box<dyn Stream> = match &shared.tls {
        None => Box::new(tcp),
        Some(acceptor) => {
            let handshake = tokio::time::timeout(shared.limits.login_timeout, acceptor.accept(tcp));
            match tokio::select! { _ = until_set(&mut stopping) => return, result = handshake => result } {
                Ok(Ok(stream)) => Box::new(stream),
                Ok(Err(e)) => return (shared.log)(Level::Debug, &format!("connection ended: TLS handshake failed: {e}")),
                Err(_) => return (shared.log)(Level::Debug, "connection ended: TLS handshake timed out"),
            }
        }
    };
    let (read, write) = tokio::io::split(stream);
    let mut reader = FrameReader::new(read, Some(shared.limits.login_timeout));
    // Until it logs in, a connection may be anyone's: only frames the size of
    // a login are read, and the whole login must finish in time, not each step.
    reader.max_frame = MAX_LOGIN_FRAME;
    let mut writer = FrameWriter::new(write);

    let login = tokio::select! {
        _ = until_set(&mut stopping) => return writer.close().await,
        login = tokio::time::timeout(shared.limits.login_timeout, login(&shared, &mut reader, &mut writer)) => {
            login.unwrap_or_else(|_| Err(Failure::Ended(ProtocolError::Closed("login timed out".into()))))
        }
    };
    let username = match login {
        Ok(username) => username,
        Err(Failure::Refused(refused)) => {
            (shared.log)(Level::Info, &format!("login refused: {}", refused.log_as.as_deref().unwrap_or(&refused.reason)));
            let _ = writer.send(&Message::Error { reason: refused.reason }).await;
            writer.close().await;
            return reader.drain(LINGER, LINGER_BYTES).await; // so that the reason arrives
        }
        Err(Failure::Ended(e)) => {
            (shared.log)(Level::Debug, &format!("connection ended: {e}"));
            return writer.close().await;
        }
    };

    // Registered: from now on everything to this client goes through its queue.
    let (queue, queue_rx) = mpsc::unbounded_channel();
    let (kill, killed) = watch::channel(false);
    let handle = Arc::new(ClientHandle {
        username: username.clone(),
        queue,
        queued: AtomicUsize::new(0),
        max_queue_bytes: shared.limits.max_queue_bytes,
        total: shared.queued.clone(),
        max_total: shared.limits.max_total_queue_bytes,
        dropped: AtomicBool::new(false),
        kill,
        log: shared.log.clone(),
    });
    let mut writing = Some(tokio::spawn(write_loop(writer, queue_rx, handle.clone(), killed.clone())));
    let old = shared.state.lock().unwrap().online.insert(username.clone(), handle.clone());
    if let Some(old) = old {
        // Same user reconnecting: the newest connection wins.
        (shared.log)(Level::Info, &format!("{username} reconnected; closing the old connection"));
        old.close_now();
    }
    handle.deliver(&Message::Welcome);
    (shared.log)(Level::Info, &format!("{username} is online"));

    let ended = tokio::select! {
        _ = until_set(&mut stopping) => None,
        _ = wait_killed(killed) => None,
        ended = relay(&shared, &handle, &mut reader) => Some(ended),
    };
    if let Some(Err(e)) = &ended {
        (shared.log)(Level::Debug, &format!("connection ended: {e}"));
    }
    {
        let mut state = shared.state.lock().unwrap();
        if state.online.get(&username).is_some_and(|current| Arc::ptr_eq(current, &handle)) {
            state.online.remove(&username);
            drop(state);
            (shared.log)(Level::Info, &format!("{username} is offline"));
        }
    }
    let flush = if *stopping.borrow() { Duration::ZERO } else { Duration::from_secs(1) };
    handle.stop(&mut writing, flush).await;
    if matches!(ended, Some(Ok(()))) {
        reader.drain(LINGER, LINGER_BYTES).await; // the relay ended it: so that the reason arrives
    }
}

/// How long, and how much, a connection the relay ends is still read (and
/// ignored), so that the error saying why is not lost to a connection reset.
const LINGER: Duration = Duration::from_secs(1);
const LINGER_BYTES: usize = 1 << 20;

async fn wait_killed(mut killed: watch::Receiver<bool>) {
    until_set(&mut killed).await;
}

/// Wait until the flag is set (or its sender is gone).
async fn until_set(flag: &mut watch::Receiver<bool>) {
    let _ = flag.wait_for(|set| *set).await;
}

async fn login<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    shared: &Shared,
    reader: &mut FrameReader<R>,
    writer: &mut FrameWriter<W>,
) -> Result<String, Failure> {
    let Message::Hello { username, identity, version } = reader.receive().await? else {
        return Err(Failure::Refused(LoginRefused::new("expected hello")));
    };
    if version != PROTOCOL_VERSION {
        let reason = if version < PROTOCOL_VERSION {
            "your Chatty is older than this relay's: upgrade it (run its installer again, see github.com/symantas/chatty)"
        } else {
            "this relay runs an older Chatty than yours: ask its host to upgrade"
        };
        return Err(Failure::Refused(LoginRefused {
            reason: reason.into(),
            log_as: Some(format!("{username} speaks protocol {version}, this relay {PROTOCOL_VERSION}")),
        }));
    }
    let Ok(identity) = PublicIdentity::from_raw(&identity) else {
        return Err(Failure::Refused(LoginRefused::new("invalid identity key")));
    };
    let nonce: [u8; 32] = random_bytes();
    writer.send(&Message::Challenge { nonce, server: shared.name.clone() }).await?;
    let Message::Auth { signature } = reader.receive().await? else {
        return Err(Failure::Refused(LoginRefused::new("expected auth")));
    };
    if identity.verify(&signature, &auth_payload(&nonce, &username, &shared.name)).is_err() {
        return Err(Failure::Refused(LoginRefused::new("authentication failed")));
    }
    check_membership(shared, &username, identity).map_err(Failure::Refused)?;
    Ok(username)
}

fn check_membership(shared: &Shared, username: &str, identity: PublicIdentity) -> Result<(), LoginRefused> {
    if let Some(members) = &shared.members {
        if members.get(username) != Some(identity) {
            if let Some(on_refused) = &shared.on_refused {
                on_refused(username, identity);
            }
            return Err(LoginRefused {
                reason: "not a member of this relay: ask the relay's host to add you".into(),
                log_as: Some(format!("{username} is not a member of this relay")),
            });
        }
        return Ok(());
    }
    let mut state = shared.state.lock().unwrap();
    let full = state.known.len() >= shared.limits.max_users;
    match state.known.get(username) {
        None if full => Err(LoginRefused::new("relay is full")),
        None => {
            state.known.insert(username.to_owned(), identity);
            Ok(())
        }
        Some(known) if *known != identity => Err(LoginRefused::new("username is taken by another key")),
        Some(_) => Ok(()),
    }
}

/// Pass the client's messages on until it leaves (Ok) or breaks the rules.
async fn relay<R: AsyncRead + Unpin>(shared: &Shared, handle: &ClientHandle, reader: &mut FrameReader<R>) -> Result<(), ProtocolError> {
    reader.read_timeout = Some(shared.limits.idle_timeout);
    reader.max_frame = MAX_FRAME;
    let mut bucket = TokenBucket::new(shared.limits.rate, shared.limits.burst);
    loop {
        let message = reader.receive().await?;
        if message.routed_peer().is_none() && message != Message::Ping {
            return Err(ProtocolError::invalid("only routed messages and pings are allowed after login"));
        }
        if !bucket.allow() {
            handle.deliver(&Message::Error { reason: "rate limit exceeded".into() });
            return Ok(());
        }
        if message.routed_peer().is_some() {
            route(shared, handle, message);
        }
    }
}

fn route(shared: &Shared, sender: &ClientHandle, message: Message) {
    let message = match &shared.meddle {
        Some(meddle) => match meddle(&sender.username, message) {
            Some(message) => message,
            None => return,
        },
        None => message,
    };
    deliver_routed(shared, sender, &message);
}

fn deliver_routed(shared: &Shared, sender: &ClientHandle, message: &Message) {
    let peer = message.routed_peer().expect("a routed message");
    if peer == sender.username {
        sender.deliver(&Message::Error { reason: "you cannot message yourself".into() });
        return;
    }
    let target = shared.state.lock().unwrap().online.get(peer).cloned();
    // The server stamps the authenticated sender, so it cannot be forged.
    let stamped = message.with_peer(&sender.username).expect("a routed message");
    match target {
        Some(target) if target.deliver(&stamped) => {
            (shared.log)(Level::Debug, &format!("{} -> {peer}: {}", sender.username, message.type_name()));
        }
        _ => {
            sender.deliver(&Message::Undeliverable { peer: peer.to_owned() });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_bucket_allows_bursts_then_the_rate() {
        let mut bucket = TokenBucket::new(10.0, 3);
        let start = Instant::now();
        bucket.last = start;
        assert!((0..3).all(|_| bucket.allow_at(start)));
        assert!(!bucket.allow_at(start));
        assert!(bucket.allow_at(start + Duration::from_millis(100)));
        assert!(!bucket.allow_at(start + Duration::from_millis(100)));
        // never more than the burst, however long it was idle
        let later = start + Duration::from_secs(100);
        assert!((0..3).all(|_| bucket.allow_at(later)));
        assert!(!bucket.allow_at(later));
    }

    fn cipher() -> Message {
        Message::Cipher { peer: "bob".into(), counter: 0, ciphertext: vec![0x99; 32] }
    }

    fn size(message: &Message) -> usize {
        frame(message).unwrap().len()
    }

    /// A client handle writing into `stream`, its writer task started.
    fn handle_on<W: AsyncWrite + Unpin + Send + 'static>(stream: W, budget: usize) -> (Arc<ClientHandle>, Option<JoinHandle<()>>) {
        handle_sharing(stream, budget, Arc::new(AtomicUsize::new(0)), usize::MAX)
    }

    fn handle_sharing<W: AsyncWrite + Unpin + Send + 'static>(
        stream: W,
        budget: usize,
        total: Arc<AtomicUsize>,
        max_total: usize,
    ) -> (Arc<ClientHandle>, Option<JoinHandle<()>>) {
        let (queue, queue_rx) = mpsc::unbounded_channel();
        let (kill, killed) = watch::channel(false);
        let handle = Arc::new(ClientHandle {
            username: "bob".into(),
            queue,
            queued: AtomicUsize::new(0),
            max_queue_bytes: budget,
            total,
            max_total,
            dropped: AtomicBool::new(false),
            kill,
            log: crate::logging::silent(),
        });
        let writer = tokio::spawn(write_loop(FrameWriter::new(stream), queue_rx, handle.clone(), killed));
        (handle, Some(writer))
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    #[test]
    fn a_slow_reader_is_dropped_instead_of_blocking_others() {
        runtime().block_on(async {
            // The client stopped reading: once the tiny pipe is full, writes never complete.
            let (stream, _peer) = tokio::io::duplex(8);
            let (handle, mut writer) = handle_on(stream, 3 * size(&cipher()));
            assert!(handle.deliver(&cipher()));
            tokio::time::sleep(Duration::from_millis(10)).await; // the writer takes it, and gets stuck
            assert!((0..3).all(|_| handle.deliver(&cipher()))); // the budget is used up now
            assert!(!handle.deliver(&cipher())); // over budget: bob is dropped
            assert!(!handle.deliver(&cipher())); // and stays dropped
            tokio::time::timeout(Duration::from_secs(1), writer.take().unwrap()).await.unwrap().unwrap();
        });
    }

    #[test]
    fn a_failed_write_drops_the_client_so_senders_are_told() {
        // Otherwise later messages would vanish into a queue nobody drains.
        runtime().block_on(async {
            let (stream, peer) = tokio::io::duplex(8);
            drop(peer);
            let (handle, mut writer) = handle_on(stream, MAX_QUEUE_BYTES);
            assert!(handle.deliver(&cipher()));
            tokio::time::sleep(Duration::from_millis(10)).await; // the writer hits the error
            assert!(!handle.deliver(&cipher()));
            handle.stop(&mut writer, Duration::from_secs(1)).await;
        });
    }

    #[test]
    fn the_queue_budget_counts_bytes_not_messages() {
        runtime().block_on(async {
            let small = Message::Undeliverable { peer: "bob".into() };
            let big = Message::Cipher { peer: "bob".into(), counter: 0, ciphertext: vec![0x99; 30_000] };
            let budget = size(&big) + size(&small);
            let (stream, _peer) = tokio::io::duplex(1);
            let (handle, mut writer) = handle_on(stream, budget);
            writer.take().unwrap().abort(); // nothing is ever written
            assert!(handle.deliver(&big) && handle.deliver(&small));
            assert!(!handle.deliver(&small)); // one more than the budget allows

            let (stream, _peer) = tokio::io::duplex(1);
            let (many, mut writer) = handle_on(stream, budget);
            writer.take().unwrap().abort();
            assert!((0..budget / size(&small)).all(|_| many.deliver(&small)));
            assert!(!many.deliver(&small));
        });
    }

    #[test]
    fn concurrent_senders_never_overshoot_the_budget() {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let budget = 7 * size(&cipher());
        let (stream, _peer) = tokio::io::duplex(1);
        let (handle, mut writer) = runtime.block_on(async { handle_on(stream, budget) });
        writer.take().unwrap().abort(); // nothing is ever written: the queue only fills
        let delivered: usize = std::thread::scope(|scope| {
            let senders: Vec<_> = (0..8).map(|_| scope.spawn(|| (0..50).filter(|_| handle.deliver(&cipher())).count())).collect();
            senders.into_iter().map(|s| s.join().unwrap()).sum()
        });
        assert!(handle.queued.load(Ordering::SeqCst) <= budget);
        assert!(delivered <= 7, "{delivered} frames queued, budget 7");
    }

    #[test]
    fn sent_messages_free_their_share_of_the_budget() {
        runtime().block_on(async {
            let (stream, mut peer) = tokio::io::duplex(1 << 20);
            let (handle, mut writer) = handle_on(stream, 2 * size(&cipher()));
            for _ in 0..10 {
                // far more than fits at once, but the writer keeps up
                assert!(handle.deliver(&cipher()));
                tokio::task::yield_now().await;
            }
            handle.stop(&mut writer, Duration::from_secs(1)).await;
            let mut received = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut received).await.unwrap();
            assert_eq!(received.len(), 10 * size(&cipher()));
        });
    }

    #[test]
    fn the_relay_wide_budget_bounces_messages_and_is_given_back() {
        runtime().block_on(async {
            let total = Arc::new(AtomicUsize::new(0));
            let max_total = 3 * size(&cipher());
            // Neither client ever reads: their writers are stuck on a full pipe.
            let (stream, _a_peer) = tokio::io::duplex(1);
            let (a, mut a_writer) = handle_sharing(stream, MAX_QUEUE_BYTES, total.clone(), max_total);
            let (stream, _b_peer) = tokio::io::duplex(1);
            let (b, _b_writer) = handle_sharing(stream, MAX_QUEUE_BYTES, total.clone(), max_total);
            assert!(a.deliver(&cipher()) && a.deliver(&cipher()) && b.deliver(&cipher()));
            assert!(!b.deliver(&cipher())); // the relay is full: bounced...
            assert!(!b.dropped.load(Ordering::SeqCst)); // ...but b is not dropped for it
            assert!(total.load(Ordering::SeqCst) <= max_total);
            let writer = a_writer.take().unwrap();
            writer.abort();
            let _ = writer.await; // the writer let go of a
            drop(a); // a's unsent frames are given back
            assert!(total.load(Ordering::SeqCst) <= size(&cipher()));
            assert!(b.deliver(&cipher()));
        });
    }

    #[test]
    fn a_relay_name_must_be_a_lowercase_host_name() {
        let config = RelayConfig::new("Bad Name", None, crate::logging::silent());
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let error = runtime.block_on(RelayServer::start(config, "127.0.0.1", 0)).err().unwrap();
        assert!(error.to_string().contains("use its lowercase hostname or IP"));
    }
}
