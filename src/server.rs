// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The relay server.
//!
//! The relay's only job is to pass sealed envelopes between friends who are
//! online. It never sees plaintext or session keys; at most it learns *who*
//! talks to *whom* and *when* (metadata).
//!
//! Defences built in:
//!
//! * Login is a challenge-response signature over the relay's own name, its
//!   owner's key and the TLS connection, so nobody can use your username without
//!   your private key, and a signature made for one connection is useless on
//!   any other. An optional allowlist restricts the relay to known friends' keys.
//! * The relay proves first that it is its owner's, but only to a visitor who
//!   knows the owner's key already (from their invite code): someone who found
//!   the address alone does not learn whose it is.
//! * Strangers cannot crowd friends out. Connections that have not logged in
//!   have a small pool of their own, apart from logged-in clients: per network
//!   (an IPv4 /24, an IPv6 /64) new connections are rate-limited before the
//!   TLS handshake, and few may wait at once. When the pool is full, one of
//!   its connections, picked at random, is closed to make room: neither holding
//!   connections open nor opening new ones all the time keeps out a friend
//!   whose login takes a while. The TLS handshake and the login share one
//!   short deadline. Behind Tor (an onion service), where every connection comes
//!   from this computer, each Tor circuit counts as a network of its own, with a
//!   lower rate: a friend needs one connection on it, and a circuit costs little.
//! * The member list is consulted off the async workers (it may be slow: a
//!   keyring, a file), one lookup at a time, and again every few seconds for
//!   everyone the relay remembers: a removed contact is disconnected within
//!   two rechecks (20 seconds).
//! * A login lasts no longer than the helper keys that signed it, the visitor's and the
//!   owner's (see `crypto::Lasts`). Either side renews it on the open connection: it signs the same
//!   login again with its new helper key, in another `auth` or `challenge`.
//! * Each user has a message rate limit and a login rate limit, which last
//!   across reconnects; every connection has an idle timeout.
//! * Each client has an outbound queue with its own writer task, bounded in
//!   bytes, in all and per sender. A message that does not fit bounces to its
//!   sender (as if the recipient were offline); a client whose socket stops
//!   taking data altogether is disconnected instead of blocking everyone else
//!   or filling the relay's memory.
//! * The log names nobody, at any level: no usernames, no addresses, no
//!   networks and no Tor circuits. Whoever gets hold of it learns what happened
//!   to the relay, not who uses it.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use crate::client::Contacts;
use crate::crypto::{constant_time_eq, random_bytes, Clock, Lasts, Proof, ProofError, PublicIdentity, Signer};
use crate::logging::{Level, Log};
use crate::protocol::{
    check_server_name, frame, FrameReader, FrameWriter, Login, Message, ProtocolError, Stream, MAX_FRAME, MAX_LOGIN_FRAME, OTHER_OWNER,
    OTHER_TIME, PROTOCOL_VERSION,
};
use crate::screen::BoxFuture;
use crate::tls::login_binding;
use crate::tor::{Link, Place};

/// Per client: room for the file parts a sender may have in flight to it
/// (see `client::Options::file_window`), several senders at once, and chat.
pub const MAX_QUEUE_BYTES: usize = 8 * 1024 * 1024;
/// All clients' queues together: what the relay may hold in memory, however
/// many clients stop reading.
pub const MAX_TOTAL_QUEUE_BYTES: usize = 256 * 1024 * 1024;

/// What a removed member is told as they are disconnected.
pub const REMOVED: &str = "you were removed from this relay's members";

// What a relay warns of.
pub(crate) const NOT_READING: &str = "dropping a client: not reading its messages";
pub(crate) const NOT_FROM_TOR: &str = "a connection on the Tor port did not start with Tor's PROXY header: closed";
pub(crate) const TOO_OFTEN: &str = "refusing a connection: its network connects too often";
/// (after how many)
pub(crate) const MORE_REFUSED: &str = " more connection(s) refused or closed";

/// Networks whose connection rate is remembered at once, at most.
const MAX_TRACKED_NETWORKS: usize = 4096;
/// Refusals logged one by one in each window; the rest are only counted.
const DETAILED_REFUSALS: usize = 5;
/// How long a kicked client has to take the reason before it is cut off.
const KICK_GRACE: Duration = Duration::from_secs(1);
/// Whoever has the owner's key has this long to renew a login with it.
const RENEW_WITHIN: Duration = Duration::from_secs(5);
/// Why someone is disconnected whose login was not renewed in time.
const RAN_OUT: &str = "your login has run out, as it does once a day: connect again";

/// Whose relay it is. Where the relay runs apart from the owner's key, that is asked for each signature.
pub trait Owner: Send + Sync {
    fn public(&self) -> &PublicIdentity;
    /// The signature of [`Login::owner_payload`] with the relay's `nonce`, and of nothing else.
    /// None: whoever has the key is gone, or the key has run out.
    fn prove<'a>(&'a self, login: Login<'a>, nonce: [u8; 32]) -> BoxFuture<'a, Option<Proof>>;
}

impl Owner for Signer {
    fn public(&self) -> &PublicIdentity {
        Signer::public(self)
    }

    fn prove<'a>(&'a self, login: Login<'a>, nonce: [u8; 32]) -> BoxFuture<'a, Option<Proof>> {
        Box::pin(std::future::ready(self.sign(|by| login.owner_payload(&nonce, by)).ok()))
    }
}

/// Told who was turned away for not being a member, with the key they proved
/// they hold: the operator can let them in (after comparing safety numbers)
/// without asking for their invite code.
pub type OnRefused = Arc<dyn Fn(&str, PublicIdentity) + Send + Sync>;

/// Told when a user comes online (true) or goes offline (false). Called
/// without the relay's lock held; it must not block.
pub type OnPresence = Arc<dyn Fn(&str, bool) + Send + Sync>;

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
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether it would be full again at `now`: then forgetting it changes nothing.
    fn is_full_at(&self, now: Instant) -> bool {
        self.tokens + now.saturating_duration_since(self.last).as_secs_f64() * self.rate >= self.burst
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = self.burst.min(self.tokens + elapsed * self.rate);
        self.last = now;
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Logged-in clients, at most.
    pub max_connections: usize,
    /// Connections not logged in yet, at most. A newcomer past that closes one of them, picked at random.
    pub max_pending: usize,
    /// Of those, from one network (an IPv4 /24 or IPv6 /64). A newcomer past that closes its network's oldest.
    pub max_pending_per_network: usize,
    /// New connections from one network: per second on average, and in a burst.
    pub connect_rate: f64,
    pub connect_burst: u32,
    /// The same on one Tor circuit.
    pub circuit_rate: f64,
    pub circuit_burst: u32,
    /// Usernames remembered without an allowlist.
    pub max_users: usize,
    /// The TLS handshake and the login together, from the moment the connection is accepted.
    pub login_timeout: Duration,
    /// The same behind Tor, where each round trip of the three can take seconds.
    pub onion_login_timeout: Duration,
    pub idle_timeout: Duration,
    /// Messages from one user (all their connections, across reconnects): per second, and in a burst.
    pub rate: f64,
    pub burst: u32,
    /// Logins of one user: per second, and in a burst.
    pub login_rate: f64,
    pub login_burst: u32,
    pub max_queue_bytes: usize,
    /// Of one client's queue, what messages from one sender may fill.
    pub max_queue_bytes_per_sender: usize,
    pub max_total_queue_bytes: usize,
    /// A client whose socket takes no frame for this long is disconnected.
    pub write_stall: Duration,
    /// How often the member list is asked again about everyone the relay
    /// remembers. Someone missing from it twice in a row is disconnected.
    pub member_recheck: Duration,
    /// How often the relay pings each client (so dead connections are noticed, and NATs keep them).
    pub ping_interval: Duration,
    /// How long a user's rate limits are remembered after they leave.
    pub remember_users: Duration,
    /// Refusals are logged one by one only a few times per window, then counted.
    pub log_window: Duration,
}

impl Limits {
    pub const DEFAULT: Limits = Limits {
        max_connections: 100,
        max_pending: 128,
        max_pending_per_network: 4,
        connect_rate: 5.0,
        connect_burst: 10,
        // A friend dials once, and again after 5 seconds at the soonest.
        circuit_rate: 0.5,
        circuit_burst: 3,
        max_users: 1000,
        login_timeout: Duration::from_secs(5),
        onion_login_timeout: Duration::from_secs(15),
        idle_timeout: Duration::from_secs(600),
        // Clients pace their files to stay under this (client::Options::file_rate).
        rate: 200.0,
        burst: 400,
        // One login every 2 seconds, after a few at once (a flaky network).
        login_rate: 0.5,
        login_burst: 3,
        max_queue_bytes: MAX_QUEUE_BYTES,
        max_queue_bytes_per_sender: MAX_QUEUE_BYTES / 2,
        max_total_queue_bytes: MAX_TOTAL_QUEUE_BYTES,
        write_stall: Duration::from_secs(30),
        member_recheck: Duration::from_secs(10),
        ping_interval: Duration::from_secs(60),
        remember_users: Duration::from_secs(600),
        log_window: Duration::from_secs(10),
    };
}

impl Default for Limits {
    fn default() -> Self {
        Limits::DEFAULT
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

    fn log_text(&self) -> String {
        format!("login refused: {}", self.log_as.as_deref().unwrap_or(&self.reason))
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
    /// A frame, and who sent it (None: the relay itself).
    Frame(Vec<u8>, Option<String>),
    /// Flush what is queued, then close.
    Close,
}

/// An authenticated client: an outbound queue drained by one writer task.
///
/// All messages to the client go through `deliver`, so writes never interleave.
/// The queue is bounded by the encoded size of what it holds, not by a message
/// count: frames vary from a few bytes to 512 KiB, so only a byte budget really
/// caps the memory each client can pin. A budget shared by all clients caps the
/// relay's, and a share per sender keeps one friend from filling another's
/// queue for everyone. A message that does not fit bounces to its sender; the
/// recipient stays (a sender must not be able to get a friend disconnected).
/// A client that takes nothing at all is found by its writer: a write that
/// stalls for `Limits::write_stall` disconnects it.
struct ClientHandle {
    username: String,
    /// The key they logged in with: the member list is asked about it again while they stay.
    identity: PublicIdentity,
    queue: mpsc::UnboundedSender<Out>,
    queued: AtomicUsize,
    max_queue_bytes: usize,
    /// Bytes queued from each sender, and the most allowed.
    per_sender: Mutex<HashMap<String, usize>>,
    max_per_sender: usize,
    /// Bytes queued for all clients, and the most allowed.
    total: Arc<AtomicUsize>,
    max_total: usize,
    write_stall: Duration,
    dropped: AtomicBool,
    /// Ends the connection at once: its writer and its reader.
    kill: watch::Sender<bool>,
    /// The user's message rate, shared by all their connections.
    rate: Arc<Mutex<TokenBucket>>,
    log: Log,
    login: OpenLogin,
}

/// A login that was let in: what its signatures were for, and until when it lasts.
struct OpenLogin {
    binding: [u8; 32],
    theirs: [u8; 32],
    ours: [u8; 32],
    lasts: Mutex<Lasts>,
}

impl OpenLogin {
    fn signed<'a>(&'a self, shared: &'a Shared) -> Login<'a> {
        Login { owner: shared.identity.public(), server: &shared.name, binding: &self.binding, nonce: &self.theirs }
    }
}

impl ClientHandle {
    /// A handle, with the receiving ends of its queue and kill switch (for its writer).
    #[allow(clippy::too_many_arguments)]
    fn new(
        username: &str,
        identity: PublicIdentity,
        limits: &Limits,
        total: Arc<AtomicUsize>,
        rate: Arc<Mutex<TokenBucket>>,
        log: Log,
        login: OpenLogin,
    ) -> (Arc<ClientHandle>, mpsc::UnboundedReceiver<Out>, watch::Receiver<bool>) {
        let (queue, queue_rx) = mpsc::unbounded_channel();
        let (kill, killed) = watch::channel(false);
        let handle = Arc::new(ClientHandle {
            username: username.to_owned(),
            identity,
            queue,
            queued: AtomicUsize::new(0),
            max_queue_bytes: limits.max_queue_bytes,
            per_sender: Mutex::new(HashMap::new()),
            max_per_sender: limits.max_queue_bytes_per_sender,
            total,
            max_total: limits.max_total_queue_bytes,
            write_stall: limits.write_stall,
            dropped: AtomicBool::new(false),
            kill,
            rate,
            log,
            login,
        });
        (handle, queue_rx, killed)
    }

    /// Queue a message from the relay itself. Returns false if the client is gone or has no room.
    fn deliver(&self, message: &Message) -> bool {
        self.enqueue(message, None)
    }

    /// Queue a message `sender` sent. Returns false (it bounces) if the client is gone or has no room for it.
    fn deliver_from(&self, sender: &str, message: &Message) -> bool {
        self.enqueue(message, Some(sender))
    }

    fn enqueue(&self, message: &Message, sender: Option<&str>) -> bool {
        if self.dropped.load(Ordering::SeqCst) {
            return false;
        }
        let Ok(bytes) = frame(message) else { return false };
        let size = bytes.len();
        if !reserve(&self.queued, size, self.max_queue_bytes) {
            (self.log)(Level::Debug, "a client is behind on its messages: bouncing one");
            return false;
        }
        if let Some(sender) = sender {
            if !self.reserve_for(sender, size) {
                self.queued.fetch_sub(size, Ordering::SeqCst);
                (self.log)(Level::Debug, "a sender has filled its share of a client's queue: bouncing");
                return false;
            }
        }
        if !reserve(&self.total, size, self.max_total) {
            // The relay is full: this message bounces (the sender is told), the client stays.
            self.release(size, sender, false);
            (self.log)(Level::Debug, "relay memory full: bouncing a message");
            return false;
        }
        if self.queue.send(Out::Frame(bytes, sender.map(str::to_owned))).is_err() {
            self.close_now();
            return false;
        }
        true
    }

    /// Count `size` more bytes from `sender`, unless that is past its share.
    fn reserve_for(&self, sender: &str, size: usize) -> bool {
        let mut shares = self.per_sender.lock().unwrap();
        let share = shares.get(sender).copied().unwrap_or(0);
        if share.saturating_add(size) > self.max_per_sender {
            return false;
        }
        shares.insert(sender.to_owned(), share + size);
        true
    }

    /// A frame of `size` bytes left the queue (written, or given up): its budgets are free again.
    fn release(&self, size: usize, sender: Option<&str>, total: bool) {
        self.queued.fetch_sub(size, Ordering::SeqCst);
        if total {
            self.total.fetch_sub(size, Ordering::SeqCst);
        }
        if let Some(sender) = sender {
            let mut shares = self.per_sender.lock().unwrap();
            if let Some(share) = shares.get_mut(sender) {
                *share = share.saturating_sub(size);
                if *share == 0 {
                    shares.remove(sender);
                }
            }
        }
    }

    /// Close immediately, discarding anything still queued.
    fn close_now(&self) {
        self.dropped.store(true, Ordering::SeqCst);
        let _ = self.kill.send(true);
    }

    /// Tell the client why, then close: what is queued is sent first, but a
    /// client that does not take it within `KICK_GRACE` is cut off.
    fn kick(self: &Arc<Self>, reason: &str) {
        self.deliver(&Message::Error { reason: reason.into() });
        if self.dropped.swap(true, Ordering::SeqCst) {
            return; // already going
        }
        let _ = self.queue.send(Out::Close);
        let handle = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(KICK_GRACE).await;
            handle.close_now();
        });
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
        let Some(Out::Frame(bytes, sender)) = item else { break };
        handle.release(bytes.len(), sender.as_deref(), true);
        let sent = tokio::select! {
            biased;
            _ = until_set(&mut kill) => break,
            sent = tokio::time::timeout(handle.write_stall, writer.send_frame(&bytes)) => sent,
        };
        match sent {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                // A dead writer must not leave the client looking reachable, or
                // later messages would vanish without senders being told.
                handle.close_now();
                break;
            }
            Err(_) => {
                (handle.log)(Level::Warning, NOT_READING);
                handle.close_now();
                break;
            }
        }
    }
    writer.close().await;
}

/// Ping the client now and then, forever: a dead connection then fails a
/// write and ends, and a router between keeps the connection open.
async fn ping_loop(handle: &ClientHandle, every: Duration) {
    loop {
        tokio::time::sleep(every).await;
        handle.deliver(&Message::Ping);
    }
}

// --- networks ---------------------------------------------------------------------------

/// The network an address belongs to, for limits: one person can easily
/// have many addresses in it (an IPv6 /64 is theirs alone; a /24 is close).
///
/// It has no way to be shown, on purpose: it must not reach the log.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(test, derive(Debug))]
enum Network {
    V4([u8; 3]),
    V6([u16; 4]),
    /// A Tor circuit to the relay's onion service: Tor names it in a PROXY
    /// header. New circuits cost a stranger some work, as new addresses do.
    Circuit(u32),
}

impl Network {
    fn of(ip: IpAddr) -> Network {
        match ip.to_canonical() {
            IpAddr::V4(ip) => {
                let [a, b, c, _] = ip.octets();
                Network::V4([a, b, c])
            }
            IpAddr::V6(ip) => {
                let s = ip.segments();
                Network::V6([s[0], s[1], s[2], s[3]])
            }
        }
    }
}

// --- the server -----------------------------------------------------------------------

/// What the relay keeps about a user between connections.
struct User {
    /// The key they logged in with (a member's, when there is an allowlist: checked again regularly).
    key: PublicIdentity,
    messages: Arc<Mutex<TokenBucket>>,
    logins: TokenBucket,
    /// None while online.
    offline_since: Option<Instant>,
}

/// A connection that has not logged in yet.
struct Pending {
    id: u64,
    network: Network,
    /// Set to close it, for a newer one.
    evict: watch::Sender<bool>,
}

struct State {
    /// username -> key (no allowlist)
    known: HashMap<String, PublicIdentity>,
    online: HashMap<String, Arc<ClientHandle>>,
    /// Users who logged in recently (online, or gone for less than `Limits::remember_users`).
    users: HashMap<String, User>,
    /// Oldest first.
    pending: Vec<Pending>,
    next_pending: u64,
    connect_rates: HashMap<Network, TokenBucket>,
    /// Every connection task, logged in or not.
    connections: usize,
}

impl State {
    /// Whether `network` may open another connection now.
    fn allow_connect(&mut self, network: Network, now: Instant, limits: &Limits) -> bool {
        if !self.connect_rates.contains_key(&network) && self.connect_rates.len() >= MAX_TRACKED_NETWORKS {
            self.connect_rates.retain(|_, bucket| !bucket.is_full_at(now));
            if self.connect_rates.len() >= MAX_TRACKED_NETWORKS {
                return false; // that many networks at once: an attack; turn newcomers away
            }
        }
        let bucket = self.connect_rates.entry(network).or_insert_with(|| match network {
            Network::Circuit(_) => TokenBucket::new(limits.circuit_rate, limits.circuit_burst),
            _ => TokenBucket::new(limits.connect_rate, limits.connect_burst),
        });
        bucket.allow_at(now)
    }

    /// Close pending connections to make room for one from `network`, if needed; whether it was.
    ///
    /// A network's oldest makes room for its newest. When the whole pool is
    /// full, it is anyone's, by chance: if it were the oldest, someone who
    /// opens new ones fast enough would close every friend's before they
    /// could log in, which takes a second or two over Tor.
    fn make_room(&mut self, network: Network, limits: &Limits) -> bool {
        let mut from_network = self.pending.iter().enumerate().filter(|(_, p)| p.network == network).map(|(at, _)| at);
        let at = match from_network.next() {
            Some(oldest) if 1 + from_network.count() >= limits.max_pending_per_network => oldest,
            _ if self.pending.len() >= limits.max_pending => (u64::from_le_bytes(random_bytes()) % self.pending.len() as u64) as usize,
            _ => return false,
        };
        let _ = self.pending.remove(at).evict.send(true);
        true
    }
}

/// Logs refusals one by one only a few times per window, and counts the rest.
#[derive(Default)]
struct Throttle {
    logged: usize,
    suppressed: usize,
}

struct Shared {
    /// Bytes queued for all clients (see `ClientHandle`).
    queued: Arc<AtomicUsize>,
    name: String,
    /// Proves at each login that this is its owner's relay.
    identity: Arc<dyn Owner>,
    /// None: anyone. May change while the relay runs.
    members: Option<Arc<dyn Contacts>>,
    on_refused: Option<OnRefused>,
    on_presence: Option<OnPresence>,
    limits: Limits,
    tls: Option<TlsAcceptor>,
    log: Log,
    /// Only to and from this user, if set (see [`RelayConfig::owner`]).
    owner: Option<String>,
    meddle: Option<Meddler>,
    clock: Clock,
    state: Mutex<State>,
    /// One member lookup at a time: each may be slow, and a stranger can ask for one.
    lookups: Arc<Semaphore>,
    refusals: Mutex<Throttle>,
    /// Signalled when the last connection has ended.
    idle: Notify,
}

impl Shared {
    /// Log a refusal, unless this window has seen enough of them: a flood of
    /// strangers must not flood the log (or the chat, for a relay in a chat).
    fn refused(&self, level: Level, text: &str) {
        let detailed = {
            let mut throttle = self.refusals.lock().unwrap();
            if throttle.logged < DETAILED_REFUSALS {
                throttle.logged += 1;
                true
            } else {
                throttle.suppressed += 1;
                false
            }
        };
        if detailed {
            (self.log)(level, text);
        }
    }

    /// End the window: how many refusals were not logged one by one.
    fn report_refusals(&self) {
        let suppressed = std::mem::take(&mut *self.refusals.lock().unwrap()).suppressed;
        if suppressed > 0 {
            let seconds = self.limits.log_window.as_secs_f64();
            (self.log)(Level::Warning, &format!("{suppressed}{MORE_REFUSED} in the last {seconds} s (not logged one by one)"));
        }
    }
}

/// A running relay. It stops when `stop` is called.
pub struct RelayServer {
    port: u16,
    shared: Arc<Shared>,
    shutdown: watch::Sender<bool>,
    accepting: Vec<JoinHandle<()>>,
}

pub struct RelayConfig {
    /// The address clients dial; they sign logins for it.
    pub name: String,
    /// The relay's owner, who proves at each login that it is theirs.
    pub identity: Arc<dyn Owner>,
    /// Who may log in. `Contacts::get` may be slow (it runs off the async
    /// workers, one call at a time): it is called for logins of users the
    /// relay does not remember, and every `Limits::member_recheck` for each
    /// user it remembers.
    pub members: Option<Arc<dyn Contacts>>,
    pub on_refused: Option<OnRefused>,
    /// For an inbox's owner (relay-free mode): who arrives and leaves.
    pub on_presence: Option<OnPresence>,
    pub limits: Limits,
    /// None: no TLS (only for tests on this computer).
    pub tls: Option<Arc<ServerConfig>>,
    pub log: Log,
    /// An inbox: this relay carries messages only to and from its owner, never
    /// between two visitors. A visitor can then learn nothing about the owner's
    /// other contacts (whether they are online, even whether they exist), and
    /// the owner sees no conversation but their own.
    pub owner: Option<String>,
    #[doc(hidden)]
    pub meddle: Option<Meddler>,
    #[doc(hidden)]
    pub clock: Clock,
}

impl RelayConfig {
    pub fn new(name: &str, identity: Arc<dyn Owner>, tls: Option<Arc<ServerConfig>>, log: Log) -> RelayConfig {
        RelayConfig {
            name: name.to_owned(),
            identity,
            members: None,
            on_refused: None,
            on_presence: None,
            limits: Limits::default(),
            tls,
            log,
            owner: None,
            meddle: None,
            clock: SystemTime::now,
        }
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
        let mut server = Self::without_port(config).map_err(StartError::Name)?;
        (server.shared.log)(Level::Info, &format!("relay listening on port {port}"));
        server.port = port;
        let stopping = server.shutdown.subscribe();
        server.accepting.push(tokio::spawn(accept_loop(Listener::Port(listener), server.shared.clone(), stopping)));
        Ok(server)
    }

    /// Serve in the background whoever is let in some other way.
    pub fn without_port(config: RelayConfig) -> Result<RelayServer, InvalidName> {
        if check_server_name("name", &config.name).is_err() {
            return Err(InvalidName(config.name));
        }
        let state = State {
            known: HashMap::new(),
            online: HashMap::new(),
            users: HashMap::new(),
            pending: Vec::new(),
            next_pending: 0,
            connect_rates: HashMap::new(),
            connections: 0,
        };
        let shared = Arc::new(Shared {
            queued: Arc::new(AtomicUsize::new(0)),
            name: config.name.clone(),
            identity: config.identity,
            members: config.members,
            on_refused: config.on_refused,
            on_presence: config.on_presence,
            limits: config.limits,
            tls: config.tls.map(TlsAcceptor::from),
            log: config.log,
            owner: config.owner,
            meddle: config.meddle,
            clock: config.clock,
            state: Mutex::new(state),
            lookups: Arc::new(Semaphore::new(1)),
            refusals: Mutex::new(Throttle::default()),
            idle: Notify::new(),
        });
        let (shutdown, stopping) = watch::channel(false);
        tokio::spawn(housekeeping(shared.clone(), stopping));
        Ok(RelayServer { port: 0, shared, shutdown, accepting: vec![] })
    }

    /// Also take connections from a Tor of this computer that runs the relay
    /// as an onion service (with `HiddenServiceExportCircuitID haproxy`).
    /// Returns where to point the onion service at: `place`, or without one a
    /// port on 127.0.0.1.
    ///
    /// Every connection there must start with Tor's PROXY header, which names
    /// its circuit; one without is closed. The limits per network then apply
    /// per circuit: every connection from Tor comes from this computer, and would
    /// otherwise share one network's limits with any stranger.
    pub async fn accept_from_tor(&mut self, place: Option<Place>) -> io::Result<Place> {
        let (listener, place) = Listener::open(place.unwrap_or(Place::here(0))).await?;
        (self.shared.log)(Level::Info, &format!("relay taking connections from Tor on {place}"));
        self.accept_from_tor_on(listener);
        Ok(place)
    }

    /// The same, where another part of Chatty opened the place.
    pub fn accept_from_tor_on(&mut self, listener: Listener) {
        let stopping = self.shutdown.subscribe();
        self.accepting.push(tokio::spawn(tor_accept_loop(listener, self.shared.clone(), stopping)));
    }

    /// Let in `stream`, from this computer, which needs no TLS: nobody else can have the other end.
    /// `binding` ties the login to it, in place of what TLS would give.
    pub fn let_in(&self, stream: Link, binding: [u8; 32]) {
        let (shared, stopping) = (self.shared.clone(), self.shutdown.subscribe());
        let network = Network::of(std::net::Ipv4Addr::LOCALHOST.into());
        tokio::spawn(async move { handle_connection(shared, Arrived::Private(stream, binding), network, stopping).await });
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

    /// Stop accepting, close every connection, and wait (briefly) for them to end.
    pub async fn stop(&mut self) {
        let _ = self.shutdown.send(true);
        for task in std::mem::take(&mut self.accepting) {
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

/// Where the relay takes connections.
pub enum Listener {
    Port(TcpListener),
    /// Another of Chatty's processes has the port, and passes them on.
    #[cfg(windows)]
    Arriving(crate::parts::channel::Arriving),
    /// With the file to remove at the end, unless whoever opened it does that.
    #[cfg(unix)]
    Socket(tokio::net::UnixListener, Option<std::path::PathBuf>),
}

impl Listener {
    /// Take connections at `place` (port 0: any), and say where that is.
    async fn open(place: Place) -> io::Result<(Listener, Place)> {
        match place {
            Place::Port(address) => {
                let listener = TcpListener::bind(address).await?;
                let place = listener.local_addr()?.into();
                Ok((Listener::Port(listener), place))
            }
            #[cfg(unix)]
            Place::Socket(path) => {
                // One that was killed leaves its file, and nobody answers there any more.
                match std::fs::remove_file(&path) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
                let listener = tokio::net::UnixListener::bind(&path)?;
                Ok((Listener::Socket(listener, Some(path.clone())), Place::Socket(path)))
            }
        }
    }

    /// The next connection, and the address it comes from, if it has one.
    async fn accept(&self) -> io::Result<(Link, Option<IpAddr>)> {
        match self {
            Listener::Port(listener) => {
                let (stream, peer) = listener.accept().await?;
                let _ = stream.set_nodelay(true);
                Ok((Link::Port(stream), Some(peer.ip())))
            }
            #[cfg(windows)]
            Listener::Arriving(arriving) => Ok((arriving.accept().await?, None)),
            #[cfg(unix)]
            Listener::Socket(listener, _) => Ok((Link::Socket(listener.accept().await?.0), None)),
        }
    }
}

#[cfg(unix)]
impl Drop for Listener {
    fn drop(&mut self) {
        if let Listener::Socket(_, Some(path)) = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// The next connection, or None once the relay stops.
async fn next_connection(listener: &Listener, shared: &Shared, stopping: &mut watch::Receiver<bool>) -> Option<(Link, Option<IpAddr>)> {
    loop {
        let accepted = tokio::select! {
            _ = until_set(stopping) => return None,
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok(connection) => return Some(connection),
            Err(e) => {
                (shared.log)(Level::Debug, &format!("accept failed: {e}"));
                tokio::time::sleep(Duration::from_millis(50)).await; // e.g. out of file descriptors
            }
        }
    }
}

async fn accept_loop(listener: Listener, shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    while let Some((link, peer)) = next_connection(&listener, &shared, &mut stopping).await {
        let Some(peer) = peer else { continue }; // (it listens at a port)
        let (shared, stopping) = (shared.clone(), stopping.clone());
        tokio::spawn(async move { handle_connection(shared, Arrived::Link(link), Network::of(peer), stopping).await });
    }
}

async fn tor_accept_loop(listener: Listener, shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    while let Some((mut link, _)) = next_connection(&listener, &shared, &mut stopping).await {
        let (shared, stopping) = (shared.clone(), stopping.clone());
        tokio::spawn(async move {
            // Tor writes the header at once, before anything the other end sends.
            let header = tokio::time::timeout(shared.limits.login_timeout, read_proxy_header(&mut link)).await;
            match header {
                Ok(Some(circuit)) => handle_connection(shared, Arrived::Link(link), Network::Circuit(circuit), stopping).await,
                _ => (shared.log)(Level::Warning, NOT_FROM_TOR),
            }
        });
    }
}

/// The longest PROXY header (version 1), line end included.
const MAX_PROXY_HEADER: usize = 107;
/// Where Tor puts the circuit's number: `fc00:dead:beef:4dad::/64`.
const TOR_CIRCUIT_PREFIX: [u16; 4] = [0xfc00, 0xdead, 0xbeef, 0x4dad];

/// Read Tor's PROXY header one byte at a time (so nothing after it is taken
/// from the stream): the circuit's number, or None.
async fn read_proxy_header<R: AsyncRead + Unpin>(stream: &mut R) -> Option<u32> {
    use tokio::io::AsyncReadExt;
    let mut line = Vec::with_capacity(MAX_PROXY_HEADER);
    while !line.ends_with(b"\r\n") {
        if line.len() >= MAX_PROXY_HEADER {
            return None;
        }
        line.push(stream.read_u8().await.ok()?);
    }
    parse_proxy_header(&line)
}

/// The circuit number in the header Tor's `HiddenServiceExportCircuitID
/// haproxy` sends: `PROXY TCP6 fc00:dead:beef:4dad::HI:LO ::1 SPORT DPORT\r\n`.
/// Anything else is refused.
pub fn parse_proxy_header(line: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(line).ok()?.strip_suffix("\r\n")?;
    let fields: Vec<&str> = text.split(' ').collect();
    let ["PROXY", "TCP6", source, destination, source_port, destination_port] = fields.as_slice() else { return None };
    let source: std::net::Ipv6Addr = source.parse().ok()?;
    let _: std::net::Ipv6Addr = destination.parse().ok()?;
    let port = |text: &str| text.bytes().all(|b| b.is_ascii_digit()) && text.parse::<u16>().is_ok();
    if !port(source_port) || !port(destination_port) {
        return None;
    }
    let s = source.segments();
    if s[..4] != TOR_CIRCUIT_PREFIX || s[4] != 0 || s[5] != 0 {
        return None;
    }
    Some(u32::from(s[6]) << 16 | u32::from(s[7]))
}

/// Now and then: forget users long gone, ask the member list again, and say
/// how many refusals were not logged.
async fn housekeeping(shared: Arc<Shared>, mut stopping: watch::Receiver<bool>) {
    let limits = shared.limits;
    let mut recheck = tokio::time::interval_at(Instant::now() + limits.member_recheck, limits.member_recheck);
    recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut report = tokio::time::interval_at(Instant::now() + limits.log_window, limits.log_window);
    report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut suspects = Vec::new();
    loop {
        tokio::select! {
            _ = until_set(&mut stopping) => return,
            _ = recheck.tick() => {
                forget_old(&shared);
                renew_or_end_logins(&shared).await;
                recheck_members(&shared, &mut suspects).await;
            }
            _ = report.tick() => shared.report_refusals(),
        }
    }
}

/// End the logins whose time is over, and renew the owner's side of those that end soon.
async fn renew_or_end_logins(shared: &Shared) {
    let online: Vec<Arc<ClientHandle>> = shared.state.lock().unwrap().online.values().cloned().collect();
    let lasts = |handle: &ClientHandle| *handle.login.lasts.lock().unwrap();
    let (over, open): (Vec<_>, Vec<_>) = online.into_iter().partition(|handle| lasts(handle).is_over((shared.clock)()));
    for handle in over {
        (shared.log)(Level::Info, "disconnecting someone whose login has run out");
        handle.kick(RAN_OUT);
    }
    for handle in open {
        let now = (shared.clock)();
        // (whether there is a new helper key shows only once it has signed)
        if !lasts(&handle).ends_soon(now) {
            continue;
        }
        let nonce = handle.login.ours;
        let proving = shared.identity.prove(handle.login.signed(shared), nonce);
        let Ok(Some(proof)) = tokio::time::timeout(RENEW_WITHIN, proving).await else { return };
        if !lasts(&handle).is_due(proof.expires(), now) {
            return; // it is the old one still, for the others too
        }
        if handle.deliver(&Message::Challenge { nonce, server: shared.name.clone(), proof }) {
            handle.login.lasts.lock().unwrap().renew_ours(&proof, now);
        }
    }
}

/// Forget users gone longer than `remember_users`, and networks that have not connected lately.
fn forget_old(shared: &Shared) {
    let now = Instant::now();
    let keep = shared.limits.remember_users;
    let mut state = shared.state.lock().unwrap();
    state.users.retain(|_, user| user.offline_since.is_none_or(|since| now.saturating_duration_since(since) < keep));
    state.connect_rates.retain(|_, bucket| !bucket.is_full_at(now));
}

/// Ask the member list about everyone the relay remembers; forget those no
/// longer on it, and disconnect them if they are online.
///
/// Someone must be missing from two lists in a row (`suspects` holds those
/// missing from the last one): a list that cannot be read for a moment (a file
/// being replaced, a keyring that is busy) reads as empty, and must not
/// disconnect everyone.
async fn recheck_members(shared: &Shared, suspects: &mut Vec<(String, PublicIdentity)>) {
    let Some(members) = shared.members.clone() else { return };
    let mut remembered: Vec<(String, PublicIdentity)> = {
        let state = shared.state.lock().unwrap();
        let users = state.users.iter().map(|(name, user)| (name.clone(), user.key));
        users.chain(state.online.values().map(|h| (h.username.clone(), h.identity))).collect()
    };
    remembered.sort_by(|a, b| a.0.cmp(&b.0));
    remembered.dedup();
    let mut missing = Vec::new();
    for (name, key) in remembered {
        if lookup(shared, &members, &name, key).await == Some(false) {
            missing.push((name, key));
        }
    }
    let (gone, first_time): (Vec<_>, Vec<_>) = missing.into_iter().partition(|m| suspects.contains(m));
    *suspects = first_time;
    if gone.is_empty() {
        return;
    }
    let kicked: Vec<Arc<ClientHandle>> = {
        let mut state = shared.state.lock().unwrap();
        for (name, key) in &gone {
            if state.users.get(name).is_some_and(|user| user.key == *key) {
                state.users.remove(name);
            }
        }
        state.online.values().filter(|h| gone.iter().any(|(name, key)| *name == h.username && *key == h.identity)).cloned().collect()
    };
    for handle in kicked {
        (shared.log)(Level::Info, "disconnecting someone who is no longer a member");
        handle.kick(REMOVED);
    }
}

/// Whether the member list has `name` with this key, asked off the async workers, one
/// lookup at a time. None if it could not be asked (the relay is stopping).
async fn lookup(shared: &Shared, members: &Arc<dyn Contacts>, name: &str, key: PublicIdentity) -> Option<bool> {
    let permit = shared.lookups.clone().acquire_owned().await.ok()?;
    let (members, name) = (members.clone(), name.to_owned());
    tokio::task::spawn_blocking(move || {
        let _one_at_a_time = permit;
        members.knows(&name, &key)
    })
    .await
    .ok()
}

/// Counts a connection while it lives.
struct Slot {
    shared: Arc<Shared>,
}

impl Slot {
    fn new(shared: &Arc<Shared>) -> Slot {
        shared.state.lock().unwrap().connections += 1;
        Slot { shared: shared.clone() }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock().unwrap();
        state.connections -= 1;
        if state.connections == 0 {
            self.shared.idle.notify_waiters();
        }
    }
}

/// A place in the pool of connections not logged in yet, while it lasts.
struct PendingSlot {
    shared: Arc<Shared>,
    id: u64,
}

impl Drop for PendingSlot {
    fn drop(&mut self) {
        self.shared.state.lock().unwrap().pending.retain(|p| p.id != self.id);
    }
}

/// Let a new connection from `ip` wait to log in, making room if needed; None
/// if its network connects too often. The receiver is set if it is evicted.
fn admit(shared: &Arc<Shared>, network: Network) -> Option<(PendingSlot, watch::Receiver<bool>)> {
    let limits = &shared.limits;
    let mut state = shared.state.lock().unwrap();
    if limits.max_pending == 0 || limits.max_pending_per_network == 0 || !state.allow_connect(network, Instant::now(), limits) {
        drop(state);
        shared.refused(Level::Warning, TOO_OFTEN);
        return None;
    }
    let evicted = state.make_room(network, limits);
    let (evict, on_evicted) = watch::channel(false);
    let id = state.next_pending;
    state.next_pending += 1;
    state.pending.push(Pending { id, network, evict });
    drop(state);
    if evicted {
        shared.refused(Level::Info, "closing a connection not logged in yet, to make room for a new one");
    }
    Some((PendingSlot { shared: shared.clone(), id }, on_evicted))
}

type Reader = FrameReader<ReadHalf<Box<dyn Stream>>>;
type Writer = FrameWriter<WriteHalf<Box<dyn Stream>>>;

/// A connection that has logged in, not yet registered.
struct Entered {
    username: String,
    identity: PublicIdentity,
    login: OpenLogin,
    reader: Reader,
    writer: Writer,
}

/// A new connection.
enum Arrived {
    /// Whoever is there has to show nothing yet.
    Link(Link),
    /// See [`RelayServer::let_in`].
    Private(Link, [u8; 32]),
}

async fn handle_connection(shared: Arc<Shared>, arrived: Arrived, network: Network, mut stopping: watch::Receiver<bool>) {
    let _slot = Slot::new(&shared);
    let Some((pending, mut evicted)) = admit(&shared, network) else { return };
    // One deadline for the TLS handshake and the whole login: answering each step just in time is not enough.
    let time = match network {
        Network::Circuit(_) => shared.limits.onion_login_timeout,
        _ => shared.limits.login_timeout,
    };
    let deadline = Instant::now() + time;
    let entered = tokio::select! {
        _ = until_set(&mut stopping) => None,
        _ = until_set(&mut evicted) => None,
        entered = tokio::time::timeout_at(deadline, enter(&shared, arrived)) => entered.unwrap_or_else(|_| {
            (shared.log)(Level::Debug, "connection ended: login timed out");
            None
        }),
    };
    drop(pending);
    if let Some(entered) = entered {
        serve(&shared, entered, stopping).await;
    }
}

/// The TLS handshake and the login. None if the connection ended, or was
/// refused (and told why).
async fn enter(shared: &Shared, arrived: Arrived) -> Option<Entered> {
    let (stream, binding): (Box<dyn Stream>, [u8; 32]) = match (arrived, &shared.tls) {
        (Arrived::Private(link, binding), _) => (Box::new(link), binding),
        (Arrived::Link(link), None) => (Box::new(link), [0; 32]),
        (Arrived::Link(link), Some(acceptor)) => {
            let accepted = acceptor.accept(link).await.map_err(|e| e.to_string());
            match accepted.and_then(|stream| Ok((login_binding(stream.get_ref().1).map_err(|e| e.to_string())?, stream))) {
                Ok((binding, stream)) => (Box::new(stream), binding),
                Err(e) => {
                    (shared.log)(Level::Debug, &format!("connection ended: TLS handshake failed: {e}"));
                    return None;
                }
            }
        }
    };
    let (read, write) = tokio::io::split(stream);
    // The caller's deadline bounds every read until login.
    let mut reader = FrameReader::new(read, None);
    // Until it logs in, a connection may be anyone's: only frames the size of a login are read.
    reader.max_frame = MAX_LOGIN_FRAME;
    let mut writer = FrameWriter::new(write);
    match login(shared, &binding, &mut reader, &mut writer).await {
        Ok((username, identity, login)) => Some(Entered { username, identity, login, reader, writer }),
        Err(Failure::Refused(refused)) => {
            shared.refused(Level::Info, &refused.log_text());
            refuse(&mut reader, &mut writer, refused.reason).await;
            None
        }
        Err(Failure::Ended(e)) => {
            (shared.log)(Level::Debug, &format!("connection ended: {e}"));
            writer.close().await;
            None
        }
    }
}

/// Say why, close, and linger so that the reason arrives.
async fn refuse(reader: &mut Reader, writer: &mut Writer, reason: String) {
    let _ = writer.send(&Message::Error { reason }).await;
    writer.close().await;
    reader.drain(LINGER, LINGER_BYTES).await;
}

/// A logged-in connection, from registering it until it ends.
async fn serve(shared: &Shared, entered: Entered, mut stopping: watch::Receiver<bool>) {
    let Entered { username, identity, login, mut reader, mut writer } = entered;
    let (handle, queue_rx, killed, old) = match register(shared, &username, identity, login) {
        Ok(registered) => registered,
        Err(refused) => {
            shared.refused(Level::Info, &refused.log_text());
            return refuse(&mut reader, &mut writer, refused.reason).await;
        }
    };
    let mut writing = Some(tokio::spawn(write_loop(writer, queue_rx, handle.clone(), killed.clone())));
    if let Some(old) = old {
        // Same user reconnecting: the newest connection wins.
        (shared.log)(Level::Debug, "a client reconnected; closing the old connection");
        old.close_now();
    }
    // Presence is logged only with --verbose, and without the name: a log kept
    // for months (a journal, say) must not be a record of when each friend was online.
    (shared.log)(Level::Debug, "a client is online");
    if let Some(on_presence) = &shared.on_presence {
        on_presence(&username, true);
    }

    let ended = tokio::select! {
        _ = until_set(&mut stopping) => None,
        _ = wait_killed(killed) => None,
        _ = ping_loop(&handle, shared.limits.ping_interval) => None,
        ended = relay(shared, &handle, &mut reader) => Some(ended),
    };
    if let Some(Err(e)) = &ended {
        (shared.log)(Level::Debug, &format!("connection ended: {e}"));
    }
    {
        let mut state = shared.state.lock().unwrap();
        if state.online.get(&username).is_some_and(|current| Arc::ptr_eq(current, &handle)) {
            state.online.remove(&username);
            if let Some(user) = state.users.get_mut(&username) {
                user.offline_since = Some(Instant::now());
            }
            drop(state);
            (shared.log)(Level::Debug, "a client is offline");
            if let Some(on_presence) = &shared.on_presence {
                on_presence(&username, false);
            }
        }
    }
    let flush = if *stopping.borrow() { Duration::ZERO } else { Duration::from_secs(1) };
    handle.stop(&mut writing, flush).await;
    if matches!(ended, Some(Ok(()))) {
        reader.drain(LINGER, LINGER_BYTES).await; // the relay ended it: so that the reason arrives
    }
}

type Registered = (Arc<ClientHandle>, mpsc::UnboundedReceiver<Out>, watch::Receiver<bool>, Option<Arc<ClientHandle>>);

/// Make `username` (a member, logged in with `identity`) the online client of
/// that name, with Welcome queued first. Returns their handle, its queue and
/// kill switch, and the connection it replaces, if any.
fn register(shared: &Shared, username: &str, identity: PublicIdentity, login: OpenLogin) -> Result<Registered, LoginRefused> {
    let limits = &shared.limits;
    let mut state = shared.state.lock().unwrap();
    if state.online.len() >= limits.max_connections && !state.online.contains_key(username) {
        return Err(LoginRefused::new("relay is full"));
    }
    let user = state.users.entry(username.to_owned()).or_insert_with(|| new_user(identity, limits));
    if user.key != identity {
        *user = new_user(identity, limits); // a member's key was replaced: their old limits are not theirs
    }
    if !user.logins.allow() {
        return Err(LoginRefused {
            reason: "logging in too often: wait a few seconds".into(),
            log_as: Some("someone logs in too often".into()),
        });
    }
    user.offline_since = None;
    let rate = user.messages.clone();
    let (handle, queue_rx, killed) = ClientHandle::new(username, identity, limits, shared.queued.clone(), rate, shared.log.clone(), login);
    handle.deliver(&Message::Welcome); // before anyone can route a message to it
    let old = state.online.insert(username.to_owned(), handle.clone());
    Ok((handle, queue_rx, killed, old))
}

fn new_user(key: PublicIdentity, limits: &Limits) -> User {
    User {
        key,
        messages: Arc::new(Mutex::new(TokenBucket::new(limits.rate, limits.burst))),
        logins: TokenBucket::new(limits.login_rate, limits.login_burst),
        offline_since: Some(Instant::now()),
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
    binding: &[u8; 32],
    reader: &mut FrameReader<R>,
    writer: &mut FrameWriter<W>,
) -> Result<(String, PublicIdentity, OpenLogin), Failure> {
    let (theirs, proof) = match reader.receive().await? {
        Message::Hello { nonce, proof } => (nonce, proof),
        Message::OtherHello { version } => return Err(Failure::Refused(who_should_upgrade(version))),
        _ => return Err(Failure::Refused(LoginRefused::new("expected hello"))),
    };
    let login = Login { owner: shared.identity.public(), server: &shared.name, binding, nonce: &theirs };
    if !constant_time_eq(&proof, &login.knock()) {
        // The same words whatever they know or guess. Nothing was signed, so they have not learned whose relay this is.
        return Err(Failure::Refused(LoginRefused {
            reason: format!("{OTHER_OWNER}: ask for a new invite code"),
            log_as: Some("a visitor who does not know whose inbox this is".into()),
        }));
    }
    let nonce: [u8; 32] = random_bytes();
    let Some(owner_proof) = shared.identity.prove(login, nonce).await else {
        // The owner's key is gone, or has run out. Why is not said.
        return Err(Failure::Refused(LoginRefused::new("this inbox takes nobody just now")));
    };
    writer.send(&Message::Challenge { nonce, server: shared.name.clone(), proof: owner_proof }).await?;
    let Message::Auth { username, identity, proof } = reader.receive().await? else {
        return Err(Failure::Refused(LoginRefused::new("expected auth")));
    };
    let Ok(identity) = PublicIdentity::from_raw(&identity) else {
        return Err(Failure::Refused(LoginRefused::new("invalid identity key")));
    };
    let now = (shared.clock)();
    match proof.check(&identity, now, |by| login.visitor_payload(&nonce, &identity, &username, by)) {
        Ok(()) => {}
        Err(ProofError::Invalid) => return Err(Failure::Refused(LoginRefused::new("authentication failed"))),
        Err(ProofError::Clock) => return Err(Failure::Refused(LoginRefused::new(OTHER_TIME))),
    }
    check_membership(shared, &username, identity).await.map_err(Failure::Refused)?;
    let lasts = Mutex::new(Lasts::new(&owner_proof, &proof, now));
    Ok((username, identity, OpenLogin { binding: *binding, theirs, ours: nonce, lasts }))
}

/// What someone with another version of Chatty is told. An older one shows these words to its user.
fn who_should_upgrade(version: u64) -> LoginRefused {
    // The number is not logged: a stranger chooses it, and could write anything with it.
    let (reason, log_as) = if version < PROTOCOL_VERSION {
        (
            "your Chatty is older than your friend's: everyone has to upgrade (run its installer again, see github.com/symantas/chatty)",
            "a client's Chatty is older than this relay's",
        )
    } else {
        ("this inbox runs an older Chatty than yours: ask your friend to upgrade", "a client's Chatty is newer than this relay's")
    };
    LoginRefused { reason: reason.into(), log_as: Some(log_as.into()) }
}

async fn check_membership(shared: &Shared, username: &str, identity: PublicIdentity) -> Result<(), LoginRefused> {
    let Some(members) = &shared.members else { return check_known(shared, username, identity) };
    // A user the relay remembers was a member at the last recheck (a few seconds
    // ago at most): no lookup, so strangers' lookups never delay them.
    if shared.state.lock().unwrap().users.get(username).is_some_and(|user| user.key == identity) {
        return Ok(());
    }
    if lookup(shared, members, username, identity).await != Some(true) {
        if let Some(on_refused) = &shared.on_refused {
            on_refused(username, identity);
        }
        return Err(LoginRefused {
            reason: "not a member of this relay: ask the relay's host to add you".into(),
            log_as: Some("not a member of this relay".into()),
        });
    }
    let mut state = shared.state.lock().unwrap();
    let user = state.users.entry(username.to_owned()).or_insert_with(|| new_user(identity, &shared.limits));
    if user.key != identity {
        *user = new_user(identity, &shared.limits);
    }
    Ok(())
}

/// Without an allowlist: a username belongs to the first key that uses it.
fn check_known(shared: &Shared, username: &str, identity: PublicIdentity) -> Result<(), LoginRefused> {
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
    loop {
        let message = reader.receive().await?;
        if message.routed_peer().is_none() && !matches!(message, Message::Ping | Message::Auth { .. }) {
            return Err(ProtocolError::invalid("only routed messages, pings and renewals are allowed after login"));
        }
        if !handle.rate.lock().unwrap().allow() {
            handle.deliver(&Message::Error { reason: "rate limit exceeded".into() });
            return Ok(());
        }
        if let Message::Auth { username, identity, proof } = &message {
            renew_login(shared, handle, username, identity, proof)?;
        } else if message.routed_peer().is_some() {
            route(shared, handle, message);
        }
    }
}

/// The client signed its login again, with a new helper key.
fn renew_login(shared: &Shared, handle: &ClientHandle, name: &str, key: &[u8; 32], proof: &Proof) -> Result<(), ProtocolError> {
    let (login, now) = (&handle.login, (shared.clock)());
    let payload = |by: &_| login.signed(shared).visitor_payload(&login.ours, &handle.identity, name, by);
    if name != handle.username || key != handle.identity.raw() {
        return Err(ProtocolError::invalid("a login is renewed only by whoever logged in"));
    }
    match proof.check(&handle.identity, now, payload) {
        Ok(()) => login.lasts.lock().unwrap().renew_theirs(proof, now),
        Err(ProofError::Clock) => {} // it ends when it would have
        Err(ProofError::Invalid) => return Err(ProtocolError::invalid("a renewal that they did not sign")),
    }
    Ok(())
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

/// Deliver a routed message, or bounce it. A bounce says the same whether the
/// recipient is offline, not a member at all, or has no room: a member cannot
/// tell those apart (it learns only who is online, which chatting needs).
fn deliver_routed(shared: &Shared, sender: &ClientHandle, message: &Message) {
    let peer = message.routed_peer().expect("a routed message");
    if peer == sender.username {
        sender.deliver(&Message::Error { reason: "you cannot message yourself".into() });
        return;
    }
    // An inbox carries nothing between two visitors: to them, every other
    // name looks offline, the same answer as for a name that does not exist.
    let allowed = match &shared.owner {
        Some(owner) => sender.username == *owner || peer == owner,
        None => true,
    };
    let target = if allowed { shared.state.lock().unwrap().online.get(peer).cloned() } else { None };
    // The server stamps the authenticated sender, so it cannot be forged.
    let stamped = message.with_peer(&sender.username).expect("a routed message");
    // Nothing is logged for a delivered message, not even with --verbose: a log
    // of who wrote to whom, and when, is the relay's social graph on disk.
    let delivered = target.is_some_and(|target| target.deliver_from(&sender.username, &stamped));
    if !delivered {
        sender.deliver(&Message::Undeliverable { peer: peer.to_owned() });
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
        assert!(!bucket.is_full_at(start));
        assert!(bucket.allow_at(start + Duration::from_millis(100)));
        assert!(!bucket.allow_at(start + Duration::from_millis(100)));
        // never more than the burst, however long it was idle
        let later = start + Duration::from_secs(100);
        assert!(bucket.is_full_at(later));
        assert!((0..3).all(|_| bucket.allow_at(later)));
        assert!(!bucket.allow_at(later));
    }

    #[test]
    fn tor_proxy_headers_name_the_circuit_and_nothing_else_passes() {
        // as Tor writes it: "PROXY TCP6 %s:%x:%x %s %d %d\r\n"
        assert_eq!(parse_proxy_header(b"PROXY TCP6 fc00:dead:beef:4dad::0:1 ::1 1 7878\r\n"), Some(1));
        assert_eq!(parse_proxy_header(b"PROXY TCP6 fc00:dead:beef:4dad::12:3456 ::1 13398 7878\r\n"), Some(0x0012_3456));
        assert_eq!(parse_proxy_header(b"PROXY TCP6 fc00:dead:beef:4dad::ffff:ffff ::1 65535 7878\r\n"), Some(u32::MAX));
        for bad in [
            &b"PROXY TCP6 fc00:dead:beef:4dad::0:1 ::1 1 7878\n"[..],
            b"PROXY TCP4 127.0.0.1 127.0.0.1 1 7878\r\n",
            b"PROXY TCP6 2001:db8::1 ::1 1 7878\r\n",
            b"PROXY TCP6 fc00:dead:beef:4dad:1::1 ::1 1 7878\r\n",
            b"PROXY TCP6 fc00:dead:beef:4dad::0:1 ::1 1 78780\r\n",
            b"PROXY TCP6 fc00:dead:beef:4dad::0:1 ::1 +1 7878\r\n",
            b"PROXY TCP6 fc00:dead:beef:4dad::0:1  ::1 1 7878\r\n",
            b"PROXY TCP6 fc00:dead:beef:4dad::0:1 ::1 1 7878 x\r\n",
            b"PROXY UNKNOWN\r\n",
            b"\x16\x03\x01", // a TLS hello: a connection that skipped the header
        ] {
            assert_eq!(parse_proxy_header(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn a_proxy_header_is_read_to_its_end_and_no_further() {
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let mut stream = &b"PROXY TCP6 fc00:dead:beef:4dad::0:9 ::1 9 7878\r\nHELLO"[..];
        assert_eq!(runtime.block_on(read_proxy_header(&mut stream)), Some(9));
        assert_eq!(stream, b"HELLO");
        let long = [b'A'; 200];
        assert_eq!(runtime.block_on(read_proxy_header(&mut &long[..])), None);
        assert_eq!(runtime.block_on(read_proxy_header(&mut &b"PROXY TCP6"[..])), None);
    }

    #[test]
    fn networks_group_addresses_by_ipv4_24_and_ipv6_64() {
        let of = |ip: &str| Network::of(ip.parse().unwrap());
        assert_eq!(of("192.0.2.1"), of("192.0.2.254"));
        assert_ne!(of("192.0.2.1"), of("192.0.3.1"));
        assert_eq!(of("::ffff:192.0.2.9"), of("192.0.2.1")); // IPv4 seen through IPv6
        assert_eq!(of("2001:db8:1:2::1"), of("2001:db8:1:2:ffff::9"));
        assert_ne!(of("2001:db8:1:2::1"), of("2001:db8:1:3::1"));
    }

    fn cipher() -> Message {
        Message::Cipher { peer: "bob".into(), counter: 0, ciphertext: vec![0x99; 32] }
    }

    fn size(message: &Message) -> usize {
        frame(message).unwrap().len()
    }

    fn limits(budget: usize) -> Limits {
        Limits { max_queue_bytes: budget, max_queue_bytes_per_sender: budget, max_total_queue_bytes: usize::MAX, ..Limits::DEFAULT }
    }

    /// A client handle writing into `stream`, its writer task started.
    fn handle_on<W: AsyncWrite + Unpin + Send + 'static>(stream: W, limits: Limits) -> (Arc<ClientHandle>, Option<JoinHandle<()>>) {
        handle_sharing(stream, limits, Arc::new(AtomicUsize::new(0)))
    }

    fn handle_sharing<W: AsyncWrite + Unpin + Send + 'static>(
        stream: W,
        limits: Limits,
        total: Arc<AtomicUsize>,
    ) -> (Arc<ClientHandle>, Option<JoinHandle<()>>) {
        let signer = Signer::generate();
        let (identity, proof) = (*signer.public(), signer.sign(|_| vec![]).unwrap());
        let lasts = Mutex::new(Lasts::new(&proof, &proof, SystemTime::now()));
        let login = OpenLogin { binding: [0; 32], theirs: [0; 32], ours: [0; 32], lasts };
        let rate = Arc::new(Mutex::new(TokenBucket::new(limits.rate, limits.burst)));
        let (handle, queue_rx, killed) = ClientHandle::new("bob", identity, &limits, total, rate, crate::logging::silent(), login);
        let writer = tokio::spawn(write_loop(FrameWriter::new(stream), queue_rx, handle.clone(), killed));
        (handle, Some(writer))
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    #[test]
    fn a_full_queue_bounces_messages_and_keeps_the_client() {
        runtime().block_on(async {
            // The client stopped reading: once the tiny pipe is full, writes never complete.
            let (stream, _peer) = tokio::io::duplex(8);
            let (handle, _writer) = handle_on(stream, limits(3 * size(&cipher())));
            assert!(handle.deliver_from("alice", &cipher()));
            tokio::time::sleep(Duration::from_millis(10)).await; // the writer takes it, and gets stuck
            assert!((0..3).all(|_| handle.deliver_from("alice", &cipher()))); // the budget is used up now
            assert!(!handle.deliver_from("alice", &cipher())); // over budget: it bounces...
            assert!(!handle.dropped.load(Ordering::SeqCst)); // ...and bob stays
        });
    }

    #[test]
    fn a_client_whose_writes_stall_is_dropped() {
        runtime().block_on(async {
            let (stream, _peer) = tokio::io::duplex(8);
            let stalling = Limits { write_stall: Duration::from_millis(50), ..limits(MAX_QUEUE_BYTES) };
            let (handle, mut writer) = handle_on(stream, stalling);
            assert!(handle.deliver(&cipher()));
            tokio::time::timeout(Duration::from_secs(1), writer.take().unwrap()).await.unwrap().unwrap();
            assert!(handle.dropped.load(Ordering::SeqCst));
            assert!(!handle.deliver(&cipher())); // and stays dropped
        });
    }

    #[test]
    fn one_sender_cannot_fill_a_queue_for_everyone() {
        runtime().block_on(async {
            let (stream, _peer) = tokio::io::duplex(1);
            let shared = Limits { max_queue_bytes_per_sender: 2 * size(&cipher()), ..limits(10 * size(&cipher())) };
            let (handle, mut writer) = handle_on(stream, shared);
            writer.take().unwrap().abort(); // nothing is ever written
            assert!(handle.deliver_from("mallory", &cipher()) && handle.deliver_from("mallory", &cipher()));
            assert!(!handle.deliver_from("mallory", &cipher()));
            assert!(handle.deliver_from("alice", &cipher()));
            assert!(handle.deliver(&cipher())); // the relay's own messages count only in the whole
        });
    }

    #[test]
    fn a_failed_write_drops_the_client_so_senders_are_told() {
        // Otherwise later messages would vanish into a queue nobody drains.
        runtime().block_on(async {
            let (stream, peer) = tokio::io::duplex(8);
            drop(peer);
            let (handle, mut writer) = handle_on(stream, limits(MAX_QUEUE_BYTES));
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
            let (handle, mut writer) = handle_on(stream, limits(budget));
            writer.take().unwrap().abort(); // nothing is ever written
            assert!(handle.deliver(&big) && handle.deliver(&small));
            assert!(!handle.deliver(&small)); // one more than the budget allows

            let (stream, _peer) = tokio::io::duplex(1);
            let (many, mut writer) = handle_on(stream, limits(budget));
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
        let (handle, mut writer) = runtime.block_on(async { handle_on(stream, limits(budget)) });
        writer.take().unwrap().abort(); // nothing is ever written: the queue only fills
        let delivered: usize = std::thread::scope(|scope| {
            let senders: Vec<_> =
                (0..8).map(|_| scope.spawn(|| (0..50).filter(|_| handle.deliver_from("alice", &cipher())).count())).collect();
            senders.into_iter().map(|s| s.join().unwrap()).sum()
        });
        assert!(handle.queued.load(Ordering::SeqCst) <= budget);
        assert!(delivered <= 7, "{delivered} frames queued, budget 7");
    }

    #[test]
    fn sent_messages_free_their_share_of_the_budget() {
        runtime().block_on(async {
            let (stream, mut peer) = tokio::io::duplex(1 << 20);
            let (handle, mut writer) = handle_on(stream, limits(2 * size(&cipher())));
            for _ in 0..10 {
                // far more than fits at once, but the writer keeps up
                assert!(handle.deliver_from("alice", &cipher()));
                tokio::task::yield_now().await;
            }
            assert!(handle.per_sender.lock().unwrap().is_empty() || handle.queued.load(Ordering::SeqCst) > 0);
            handle.stop(&mut writer, Duration::from_secs(1)).await;
            let mut received = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut received).await.unwrap();
            assert_eq!(received.len(), 10 * size(&cipher()));
            assert!(handle.per_sender.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn the_relay_wide_budget_bounces_messages_and_is_given_back() {
        runtime().block_on(async {
            let total = Arc::new(AtomicUsize::new(0));
            let shared = Limits { max_total_queue_bytes: 3 * size(&cipher()), ..limits(MAX_QUEUE_BYTES) };
            // Neither client ever reads: their writers are stuck on a full pipe.
            let (stream, _a_peer) = tokio::io::duplex(1);
            let (a, mut a_writer) = handle_sharing(stream, shared, total.clone());
            let (stream, _b_peer) = tokio::io::duplex(1);
            let (b, _b_writer) = handle_sharing(stream, shared, total.clone());
            assert!(a.deliver(&cipher()) && a.deliver(&cipher()) && b.deliver(&cipher()));
            assert!(!b.deliver(&cipher())); // the relay is full: bounced...
            assert!(!b.dropped.load(Ordering::SeqCst)); // ...but b is not dropped for it
            assert!(total.load(Ordering::SeqCst) <= shared.max_total_queue_bytes);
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
        let config = RelayConfig::new("Bad Name", Arc::new(Signer::generate()), None, crate::logging::silent());
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let error = runtime.block_on(RelayServer::start(config, "127.0.0.1", 0)).err().unwrap();
        assert!(error.to_string().contains("use its lowercase hostname or IP"));
    }
}
