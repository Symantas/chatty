// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The Chatty client: logs in to a relay and runs end-to-end encrypted sessions.
//!
//! Sessions are set up on demand. The first message to a friend starts a signed
//! handshake; messages written meanwhile wait in a small outbox and are sent, in
//! order, once the session exists. All state lives in one task (an actor) that
//! handles one thing at a time - a command, an incoming message, a timer - so a
//! handshake and a chat message can never overtake each other.
//!
//! A handshake has three messages (see `crypto::Handshake`): Init, Reply,
//! Confirm. Each side switches to the new session only once the peer has
//! signed that side's own fresh key, so a handshake message a relay kept and
//! sends again, however late, can never make us install a session: an
//! answered Init changes nothing until its Confirm arrives. If both sides
//! start at once, the side with the lower identity key stays the initiator.
//!
//! A session in use is replaced by a fresh handshake every so many messages or
//! minutes, so keys stolen from memory stop working (post-compromise security).
//! Messages go on in the old session meanwhile, but only so far: once it is too
//! old, as after a pause, or has carried twice as many as it should, what you
//! write waits for the new keys, so blocking the handshake cannot keep the old
//! ones in use. A handshake left unanswered is reported, and the next message
//! retries it.
//!
//! `contacts` may change while the client runs (the CLI passes a live view of
//! the key store). Everything kept for a peer is tied to the key it was made
//! with, and is thrown away as soon as that key is removed or replaced.
//!
//! Delivery accounting: a counter gap proves that messages in the middle were
//! withheld, but nothing reveals a withheld *last* message. So every message
//! acknowledges what arrived from the peer, a peer that got a chat message and
//! has nothing to say answers with an "ack" after a short delay, and the user
//! is told when a sent message stays unconfirmed (and the session is re-keyed,
//! so confirmations work again after a gap). When a session is replaced, its
//! first message says how many were sent in the previous one, so messages
//! withheld just before a (forced) re-key are noticed too.
//!
//! Files travel as parts in ordinary encrypted messages, accounted for like
//! chat messages, one part per turn of the actor, so the chat goes on
//! meanwhile. A sender keeps at most a few parts per recipient unconfirmed (a
//! window, smaller on a slow connection), and the recipient confirms parts as
//! they arrive, so a file goes as fast as the slower of the two connections
//! allows, without ever piling up in the relay (which drops a recipient whose
//! queue overflows).
//! A pace well under the relay's rate limit bounds it on fast links.
//!
//! What a friend can make us send without the user (answers to handshakes,
//! confirmations of file parts) has a pace of its own, so that no friend can
//! push us over the relay's limit, which would end the connection.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tokio::io::AsyncRead;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{sleep_until, Instant};
use tokio_rustls::TlsConnector;

use crate::chats::{new_id, open_body, seal_body, ChatBody, Conversation, Kind, MessageId};
use crate::crypto::{
    random_bytes, Confirm, Context, Handshake, HandshakeError, Init, Lasts, Proof, ProofError, PublicIdentity, Reply, Responder, Session,
    Signer, Step,
};
use crate::files::{file_saved, fmt_seconds, Fate, FileError, FileInbox, FilePart};
use crate::group_check::GroupCheck;
use crate::protocol::{self, FrameReader, FrameWriter, Login, Message, ProtocolError, Stream};
use crate::server::TokenBucket;
use crate::tls;
use crate::tor;

const MESSAGE_DOMAIN: &[u8] = b"chatty/message/v1";
/// Messages waiting for a handshake, per peer.
pub const MAX_OUTBOX: usize = 100;
/// File parts received before they are confirmed at once (see `Options::file_window`).
const FILE_ACK_EVERY: usize = 2;
/// While a file is sent, no more is on the way than the peer confirms in this
/// fraction of `Options::confirm_timeout` (see `Link::pace`). When the keys are
/// renewed, a message waits about three times as long, which must be in time too.
const FILE_AHEAD: u32 = 6;
/// Messages read from the relay but not handled yet, at most. When the
/// client falls behind, it stops reading, and a flood waits in the relay
/// (which drops a client whose queue overflows) instead of in our memory.
const INCOMING_BACKLOG: usize = 64;
/// At most one warning (and one re-key) per peer this often for messages that
/// do not decrypt, and one notice for strangers: a relay can forge any number.
const NOTICE_INTERVAL: Duration = Duration::from_secs(10);
/// Other notices that a relay or a friend can cause at will: this many of each
/// kind in [`NOTICE_WINDOW`], and the last says that more are not shown.
const NOTICES_PER_WINDOW: u32 = 5;
const NOTICE_WINDOW: Duration = Duration::from_secs(60);
/// Answers to handshakes: per second, and in a burst. With [`Options::file_rate`]
/// and [`Options::file_ack_rate`] they stay under the relay's limit (see
/// `server::Limits`), however much friends send. What is over it is answered later.
const ANSWERS: (f64, u32) = (30.0, 60);
/// Answers to one friend's handshakes, so that none can use up the others'.
/// An honest friend starts one every `rekey_after_messages`: at the pace of files, one a second.
const ANSWERS_PER_PEER: (f64, u32) = (2.0, 10);
/// What waited for a session, once there is one: per second, and in a burst. Friends who
/// let messages pile up and then all answer at once must not reach the relay's limit either.
const QUEUED: (f64, u32) = (20.0, 100);
/// Closing waits this long for the handshakes that messages wait for: over Tor
/// one takes seconds, and the last message before you quit should still go out.
const SEND_ON_CLOSE: Duration = Duration::from_secs(5);
/// How long `Client::close` waits beyond `Options::close_timeout` (to hang up) before stopping by force.
const CLOSE_MARGIN: Duration = Duration::from_secs(2);

/// Receives what the client wants to show to the user.
pub trait Listener: Send + Sync {
    /// A verified, decrypted message from a contact.
    fn on_message(&self, sender: &str, text: &str, group: Option<&str>);
    /// Status information or a security warning.
    fn on_notice(&self, text: &str);
    /// A contact's file was received whole, checked and saved at `path`.
    fn on_file(&self, sender: &str, name: &str, size: u64, path: &Path, _group: Option<&str>) {
        self.on_notice(&format!("{sender} {}", file_saved(name, size, path)));
    }
}

/// Your verified contacts, read anew at every use (they may change while the chat runs).
pub trait Contacts: Send + Sync {
    fn get(&self, name: &str) -> Option<PublicIdentity>;
    /// Whether `name` is known, and by this key.
    fn knows(&self, name: &str, key: &PublicIdentity) -> bool {
        self.get(name).as_ref() == Some(key)
    }
    /// Who is in *your* group of this name; nobody if you have none.
    fn group(&self, _name: &str) -> Vec<String> {
        Vec::new()
    }
}

impl Contacts for HashMap<String, PublicIdentity> {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        HashMap::get(self, name).copied()
    }
}

impl Contacts for Mutex<HashMap<String, PublicIdentity>> {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        self.lock().unwrap().get(name).copied()
    }
}

/// A request the client cannot carry out (unknown contact, not connected, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientError(pub String);

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ClientError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginFailure {
    /// Nothing answers on that port.
    ConnectionRefused,
    /// The relay's certificate is not the pinned one: nothing was sent to it.
    PinMismatch,
    /// No certificate authority vouches for the relay's certificate.
    UnknownCertificate,
    /// The relay refused us: not one of the host's contacts (yet).
    NotMember,
    /// The relay did not prove that it is its owner's: it was not told who we are.
    NotTheirs,
    /// The relay runs another version of Chatty.
    OtherVersion,
    /// The two computers do not agree on the time.
    Clock,
    Other,
}

/// The relay refused the login or did not follow the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginError {
    pub message: String,
    pub kind: LoginFailure,
}

impl LoginError {
    fn new(kind: LoginFailure, message: impl Into<String>) -> Self {
        LoginError { message: message.into(), kind }
    }
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LoginError {}

/// How to check the relay's certificate.
#[derive(Clone, Debug)]
pub enum Security {
    /// Only this certificate (its SHA-256), checked before anything is sent.
    Pinned([u8; 32]),
    /// A certificate the system's certificate authorities vouch for.
    System,
    /// No TLS at all: only for tests on this computer.
    Plain,
}

#[derive(Clone, Debug)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub security: Security,
    /// Whose relay it is: it has to prove that before it learns who we are.
    pub owner: PublicIdentity,
    /// The relay's name, if it is not `host`: for your own relay, dialed on this
    /// computer but known to friends by its public address. The login is signed
    /// for that name, so only with a pin (proving it is your relay) is another name allowed.
    pub name: Option<String>,
    pub timeout: Duration,
    /// Where Tor takes connections on this computer (SOCKS5): the relay is reached only through it, and so never
    /// learns your IP address. Without one, only a relay at a loopback address can be reached.
    pub proxy: Option<tor::Place>,
}

impl Target {
    pub fn new(host: &str, port: u16, security: Security, owner: PublicIdentity) -> Target {
        Target { host: host.to_owned(), port, security, owner, name: None, timeout: Duration::from_secs(10), proxy: None }
    }

    /// What it takes to connect: neither whose relay it is, nor who we are.
    pub fn way(&self) -> Way {
        Way { host: self.host.clone(), port: self.port, security: self.security.clone(), timeout: self.timeout }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub ping_interval: Duration,
    /// Wait at least this long for a reply to carry the ack, and up to four
    /// times as long at random: the relay should not see when a message was read.
    pub ack_delay: Duration,
    pub confirm_timeout: Duration,
    /// A new handshake mixes in fresh randomness, so stolen session keys stop working.
    /// At twice as many messages, texts and files wait for it.
    pub rekey_after_messages: u64,
    /// From this age on, texts and files wait for the new handshake.
    pub rekey_after: Duration,
    pub old_session_grace: Duration,
    /// File parts sent per second at most (one per recipient), with chat messages
    /// and acks well under the relay's limit of 200 (in bursts of 400).
    pub file_rate: f64,
    /// Confirmations of file parts sent per second at most, for all files that arrive
    /// together: one for every other part. What is over it waits for the next.
    pub file_ack_rate: f64,
    /// File parts per recipient sent but not yet confirmed, at most: fewer on a
    /// slow connection. The relay queues up to `server::MAX_QUEUE_BYTES` for
    /// each recipient.
    pub file_window: usize,
    /// What arrived in groups is told to their other members (see `group_check`)
    /// after half to one and a half times this long, at random, together with what came meanwhile.
    pub check_delay: Duration,
    /// A group message that a friend has, but that has not come here this long after they said so, is missing.
    pub check_grace: Duration,
    /// For sending owed acks when closing.
    pub close_timeout: Duration,
    /// A relay that takes longer than this to accept a message has stopped
    /// reading: the connection is given up instead of freezing the client.
    pub write_timeout: Duration,
    /// A relay that keeps the connection alive (it sends a ping every minute)
    /// but says nothing for this long is gone: the connection is given up.
    pub read_timeout: Duration,
    /// How often to look whether the login or a session has to be renewed, or ends (see `crypto::Lasts`).
    pub look_every: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            ping_interval: Duration::from_secs(60),
            ack_delay: Duration::from_secs(2),
            confirm_timeout: Duration::from_secs(60),
            rekey_after_messages: 100,
            rekey_after: Duration::from_secs(600),
            old_session_grace: Duration::from_secs(30),
            file_rate: 100.0,
            file_ack_rate: 50.0,
            file_window: 8,
            check_delay: Duration::from_secs(5),
            check_grace: Duration::from_secs(60),
            close_timeout: Duration::from_secs(1),
            write_timeout: Duration::from_secs(30),
            read_timeout: Duration::from_secs(180),
            look_every: Duration::from_secs(20),
        }
    }
}

type Reader = FrameReader<tokio::io::ReadHalf<Box<dyn Stream>>>;
type Writer = FrameWriter<tokio::io::WriteHalf<Box<dyn Stream>>>;

/// A connection to a relay that showed the right certificate, before the login.
pub struct Connection {
    pub stream: Box<dyn Stream>,
    /// Ties the login to it (see `tls::login_binding`).
    pub binding: [u8; 32],
}

/// Where a connection leads, and how to know that it does.
#[derive(Clone, Debug)]
pub struct Way {
    pub host: String,
    pub port: u16,
    pub security: Security,
    /// For each step.
    pub timeout: Duration,
}

impl Way {
    fn unreachable(&self, e: &io::Error) -> LoginError {
        let kind = if e.kind() == io::ErrorKind::ConnectionRefused { LoginFailure::ConnectionRefused } else { LoginFailure::Other };
        let reason = e.to_string();
        self.failed(kind, if reason.is_empty() { "the connection was cut off" } else { &reason })
    }

    fn failed(&self, kind: LoginFailure, why: &str) -> LoginError {
        LoginError::new(kind, format!("cannot reach {}:{}: {why}", self.host, self.port))
    }

    /// Do one step of connecting, in time.
    async fn in_time<T>(&self, step: impl Future<Output = T>) -> Result<T, LoginError> {
        let late = |_| self.failed(LoginFailure::Other, &format!("no answer within {} seconds", fmt_seconds(self.timeout)));
        tokio::time::timeout(self.timeout, step).await.map_err(late)
    }

    /// Connect over what Tor gives, then check the certificate.
    pub async fn through_tor(&self, connecting: impl Future<Output = Result<tor::Link, tor::TorError>>) -> Result<Connection, LoginError> {
        let stream = self.in_time(connecting).await?.map_err(|e| {
            let kind = if matches!(e, tor::TorError::Refused) { LoginFailure::ConnectionRefused } else { LoginFailure::Other };
            self.failed(kind, &e.to_string())
        })?;
        self.secure(stream).await
    }

    /// TLS over `stream`, with the certificate checked.
    async fn secure(&self, stream: tor::Link) -> Result<Connection, LoginError> {
        let mismatch = Arc::new(AtomicBool::new(false));
        let config = match &self.security {
            Security::Plain => return Ok(Connection { stream: Box::new(stream), binding: [0; 32] }),
            Security::Pinned(pin) => tls::pinned_config(*pin, mismatch.clone()),
            Security::System => tls::system_relay_config(),
        };
        let name = tls::server_name(&self.host).map_err(|e| self.unreachable(&e))?;
        match self.in_time(TlsConnector::from(config).connect(name, stream)).await? {
            Ok(stream) => {
                let binding = tls::login_binding(stream.get_ref().1).map_err(|e| self.unreachable(&io::Error::other(e)))?;
                Ok(Connection { stream: Box::new(stream), binding })
            }
            Err(_) if mismatch.load(Ordering::SeqCst) => Err(LoginError::new(
                LoginFailure::PinMismatch,
                format!(
                    "the relay at {}:{} did not show the certificate you pinned (it may be an \
                     impostor, or its certificate was replaced); refusing to connect",
                    self.host, self.port
                ),
            )),
            Err(e) => {
                let unknown = e
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                    .is_some_and(|e| matches!(e, rustls::Error::InvalidCertificate(_)));
                let mut error = self.unreachable(&e);
                if unknown {
                    error.kind = LoginFailure::UnknownCertificate;
                }
                Err(error)
            }
        }
    }
}

/// Open the connection, and check the certificate. Nothing is said of who we are.
pub async fn open(target: &Target) -> Result<Connection, LoginError> {
    let way = target.way();
    if let Some(proxy) = target.proxy.as_ref().filter(|_| !tor::is_loopback(&way.host)) {
        return way.through_tor(tor::connect(proxy, &way.host, way.port)).await;
    }
    // Without Tor, only an address on this computer: a name is never looked up (the DNS
    // query alone would tell your network who you talk to), and nobody else is dialed.
    let Some(here) = way.host.parse::<IpAddr>().ok().filter(IpAddr::is_loopback) else {
        return Err(LoginError::new(LoginFailure::Other, format!("{} is not on this computer: only Tor can reach it", way.host)));
    };
    let place = tor::Place::from(SocketAddr::new(here, way.port));
    let stream = way.in_time(place.dial()).await?.map_err(|e| way.unreachable(&e))?;
    way.secure(stream).await
}

/// A login that the relay let in: what its signatures were for, and until when it lasts.
struct OpenLogin {
    owner: PublicIdentity,
    /// The relay's name, as checked.
    server: String,
    binding: [u8; 32],
    ours: [u8; 32],
    theirs: [u8; 32],
    lasts: Lasts,
}

impl OpenLogin {
    fn signed(&self) -> Login<'_> {
        Login { owner: &self.owner, server: &self.server, binding: &self.binding, nonce: &self.ours }
    }
}

/// Log in over `connection`.
/// Returns its two directions and the login.
async fn login(
    username: &str,
    identity: &Signer,
    target: &Target,
    connection: Connection,
) -> Result<(Reader, Writer, OpenLogin), LoginError> {
    if target.name.is_some() && !matches!(target.security, Security::Pinned(_)) {
        return Err(LoginError::new(LoginFailure::Other, "a relay's name other than the address dialed needs its certificate pinned"));
    }
    let Connection { stream, binding } = connection;
    let (read, write) = tokio::io::split(stream);
    let mut reader = FrameReader::new(read, Some(target.timeout));
    reader.max_frame = protocol::MAX_LOGIN_FRAME; // nothing bigger is part of a login
    let mut writer = FrameWriter::new(write);
    let relay = match handshake_login(username, identity, target, &binding, &mut reader, &mut writer).await {
        Ok(relay) => relay,
        Err(e) => {
            writer.close().await;
            return Err(e);
        }
    };
    reader.read_timeout = None;
    reader.max_frame = protocol::MAX_FRAME;
    Ok((reader, writer, relay))
}

async fn handshake_login(
    username: &str,
    identity: &Signer,
    target: &Target,
    binding: &[u8; 32],
    reader: &mut Reader,
    writer: &mut Writer,
) -> Result<OpenLogin, LoginError> {
    let failed = |e: ProtocolError| LoginError::new(LoginFailure::Other, format!("login failed: {e}"));
    let dialed = target.name.as_deref().unwrap_or(&target.host).to_lowercase();
    let ours: [u8; 32] = random_bytes();
    let login = Login { owner: &target.owner, server: &dialed, binding, nonce: &ours };
    writer.send(&Message::Hello { nonce: ours, proof: login.knock() }).await.map_err(failed)?;
    let challenge = reader.receive().await.map_err(|e| match e {
        // A relay of Chatty 0.6 or older hangs up on this hello, which has no name in it.
        ProtocolError::Closed(_) => LoginError::new(
            LoginFailure::OtherVersion,
            "login failed: the relay hung up. If it runs an older Chatty than yours, everyone has to upgrade",
        ),
        e => failed(e),
    })?;
    // It has not proved whose it is: only the owner's own inbox can say who is a member.
    // And only the owner's helper key can say that a clock is wrong.
    let unproven = |e: LoginError| match e.kind {
        LoginFailure::NotMember | LoginFailure::Clock => LoginError { kind: LoginFailure::NotTheirs, ..e },
        _ => e,
    };
    let (nonce, server, owner_proof) = match expect(challenge).map_err(unproven)? {
        Message::Challenge { nonce, server, proof } => (nonce, server, proof),
        _ => return Err(LoginError::new(LoginFailure::Other, "server did not follow the protocol")),
    };
    // Sign only for the relay we dialed: otherwise that relay could pass
    // us another relay's challenge and log in there as us.
    if server != dialed {
        return Err(LoginError::new(LoginFailure::Other, format!("the relay at {dialed} calls itself '{server}'; refusing to log in")));
    }
    // Until here it was told nothing of who we are, and it is not unless it is theirs.
    let now = identity.now();
    match owner_proof.check(&target.owner, now, |by| login.owner_payload(&nonce, by)) {
        Ok(()) => {}
        Err(ProofError::Clock) => return Err(LoginError::new(LoginFailure::Clock, format!("login failed: {}", protocol::OTHER_TIME))),
        Err(ProofError::Invalid) => {
            return Err(LoginError::new(
                LoginFailure::NotTheirs,
                format!("the relay at {dialed} did not prove whose it is; it was not told who you are"),
            ))
        }
    }
    let proof = identity.sign(|by| login.visitor_payload(&nonce, identity.public(), username, by));
    let proof = proof.map_err(|e| LoginError::new(LoginFailure::Other, format!("login failed: {e}")))?;
    writer.send(&Message::Auth { username: username.to_owned(), identity: *identity.public().raw(), proof }).await.map_err(failed)?;
    match expect(reader.receive().await.map_err(failed)?)? {
        Message::Welcome => {
            let lasts = Lasts::new(&proof, &owner_proof, now);
            Ok(OpenLogin { owner: target.owner, server, binding: *binding, ours, theirs: nonce, lasts })
        }
        _ => Err(LoginError::new(LoginFailure::Other, "server did not follow the protocol")),
    }
}

fn expect(message: Message) -> Result<Message, LoginError> {
    match message {
        Message::Error { reason } => {
            let kinds = [
                ("not a member", LoginFailure::NotMember),
                (protocol::OTHER_OWNER, LoginFailure::NotTheirs),
                ("upgrade", LoginFailure::OtherVersion),
                (protocol::OTHER_TIME, LoginFailure::Clock),
            ];
            let kind = kinds.into_iter().find(|(words, _)| reason.contains(words)).map_or(LoginFailure::Other, |(_, kind)| kind);
            Err(LoginError::new(kind, format!("server refused login: {reason}")))
        }
        other => Ok(other),
    }
}

// --- the client handle ------------------------------------------------------------------

enum Command {
    Send { recipients: Vec<String>, body: ChatBody, reply: oneshot::Sender<Result<(), ClientError>> },
    FilePart { recipients: Vec<String>, body: ChatBody, index: u64, reply: oneshot::Sender<Result<(), ClientError>> },
    StartSession { peer: String, reply: oneshot::Sender<Result<(), ClientError>> },
    Close { done: oneshot::Sender<()> },
}

/// A logged-in client. Cloning gives another handle to the same connection.
#[derive(Clone)]
pub struct Client {
    commands: mpsc::UnboundedSender<Command>,
    finished: watch::Receiver<bool>,
    /// The actor and the reader, stopped by force if closing takes too long.
    tasks: Arc<[tokio::task::AbortHandle; 2]>,
    close_limit: Duration,
    /// See [`Client::close_and_report`].
    report: Arc<AtomicBool>,
    /// Closing, and sending what waited (see [`SEND_ON_CLOSE`]).
    finishing: Arc<AtomicBool>,
    next_file_part: Arc<tokio::sync::Mutex<Instant>>,
    file_rate: f64,
}

impl Client {
    /// Log in, then handle the connection in the background until it ends or `close` is called.
    pub async fn connect(
        username: &str,
        identity: Arc<Signer>,
        contacts: Arc<dyn Contacts>,
        listener: Arc<dyn Listener>,
        inbox: Option<FileInbox>,
        options: Options,
        target: &Target,
    ) -> Result<Client, LoginError> {
        let checks = Arc::new(GroupCheck::new(contacts.clone(), listener.clone(), options.check_grace));
        let connection = open(target).await?;
        Client::connect_over(connection, username, identity, contacts, listener, inbox, options, target, checks).await
    }

    /// The same over an open connection to `target`, for one of several that share what arrived in groups.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_over(
        connection: Connection,
        username: &str,
        identity: Arc<Signer>,
        contacts: Arc<dyn Contacts>,
        listener: Arc<dyn Listener>,
        inbox: Option<FileInbox>,
        options: Options,
        target: &Target,
        checks: Arc<GroupCheck>,
    ) -> Result<Client, LoginError> {
        let (reader, writer, login) = login(username, &identity, target, connection).await?;
        let (commands, command_rx) = mpsc::unbounded_channel();
        let (finished_tx, finished) = watch::channel(false);
        let (incoming_tx, incoming) = mpsc::channel(INCOMING_BACKLOG);
        let reading = tokio::spawn(read_loop(reader, incoming_tx, options.read_timeout));
        let (report, finishing) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
        let mut actor = Actor {
            username: username.to_owned(),
            login,
            identity,
            contacts,
            listener,
            inbox,
            options,
            writer,
            closing: false,
            report: report.clone(),
            finishing: finishing.clone(),
            broken: false,
            links: HashMap::new(),
            pending: HashMap::new(),
            responding: HashMap::new(),
            file_acks: bucket((options.file_ack_rate, options.file_ack_rate.ceil() as u32)),
            answers: bucket(ANSWERS),
            answers_to: HashMap::new(),
            queued: bucket(QUEUED),
            unanswered: HashMap::new(),
            outbox: HashMap::new(),
            keys: HashMap::new(),
            undecryptable: Limiter::default(),
            invalid_handshake: Limiter::default(),
            strangers: Limiter::default(),
            told: HashMap::new(),
            timers: BinaryHeap::new(),
            next_id: 0,
            parked: VecDeque::new(),
            sending: VecDeque::new(),
            connection: checks.connection(),
            checks,
        };
        actor.schedule_checks();
        actor.schedule(options.ping_interval, Timer::Ping);
        actor.schedule(options.look_every, Timer::Lasts);
        let stop_reading = reading.abort_handle();
        let running = tokio::spawn(async move {
            actor.run(incoming, command_rx).await;
            reading.abort();
            let _ = finished_tx.send(true);
        });
        Ok(Client {
            commands,
            finished,
            tasks: Arc::new([running.abort_handle(), stop_reading]),
            close_limit: options.close_timeout + CLOSE_MARGIN,
            report,
            finishing,
            next_file_part: Arc::new(tokio::sync::Mutex::new(Instant::now())),
            file_rate: options.file_rate,
        })
    }

    async fn ask(&self, make: impl FnOnce(oneshot::Sender<Result<(), ClientError>>) -> Command) -> Result<(), ClientError> {
        let (reply, answer) = oneshot::channel();
        self.commands.send(make(reply)).map_err(|_| ClientError("not connected".into()))?;
        answer.await.unwrap_or_else(|_| Err(ClientError("not connected".into())))
    }

    pub async fn send(&self, conversation: &Conversation, text: &str) -> Result<(), ClientError> {
        self.send_as(conversation, text, new_id()).await
    }

    /// With this id, if it goes to a group: some of its members may be on other connections.
    pub async fn send_as(&self, conversation: &Conversation, text: &str, id: MessageId) -> Result<(), ClientError> {
        let body = ChatBody::text(text, conversation.group()).map_err(|e| ClientError(format!("cannot send this text: {e}")))?.with_id(id);
        let recipients = conversation.recipients();
        self.ask(|reply| Command::Send { recipients, body, reply }).await
    }

    /// Set up a session with `peer` before there is anything to send, unless
    /// there is one. Says nothing to the user if they do not answer.
    pub async fn start_session(&self, peer: &str) -> Result<(), ClientError> {
        let peer = peer.to_owned();
        self.ask(|reply| Command::StartSession { peer, reply }).await
    }

    /// Send the parts of a file (see `files::OutgoingFile`), in order.
    ///
    /// Paced so that, with chat messages, acks and other files being sent,
    /// the relay's rate limit is never reached. Stops with an error when a
    /// recipient cannot be reached any more (offline, not answering, no
    /// longer a contact).
    pub async fn send_file(
        &self,
        conversation: &Conversation,
        parts: impl Iterator<Item = Result<FilePart, FileError>>,
        progress: impl FnMut(&FilePart),
    ) -> Result<(), ClientError> {
        self.send_file_as(conversation, parts, new_id(), progress).await
    }

    /// With this id, as [`send_as`](Self::send_as).
    pub async fn send_file_as(
        &self,
        conversation: &Conversation,
        parts: impl Iterator<Item = Result<FilePart, FileError>>,
        id: MessageId,
        mut progress: impl FnMut(&FilePart),
    ) -> Result<(), ClientError> {
        let recipients = conversation.recipients();
        for part in parts {
            let part = part.map_err(|e| ClientError(e.0))?;
            let body = ChatBody::file(part.clone(), conversation.group()).map_err(|e| ClientError(e.to_string()))?.with_id(id);
            self.file_part_turn(recipients.len()).await;
            let (index, recipients) = (part.index, recipients.clone());
            self.ask(|reply| Command::FilePart { recipients, body, index, reply }).await?;
            progress(&part);
        }
        Ok(())
    }

    /// Wait for the turn to send `messages` file parts, taking it: all files share the pace.
    async fn file_part_turn(&self, messages: usize) {
        let turn = {
            let mut next = self.next_file_part.lock().await;
            let turn = (*next).max(Instant::now());
            *next = turn + Duration::from_secs_f64(messages as f64 / self.file_rate);
            turn
        };
        sleep_until(turn).await;
    }

    /// Wait until the connection has ended (the relay went away, or `close`).
    pub async fn closed(&self) {
        let mut finished = self.finished.clone();
        let _ = finished.wait_for(|done| *done).await; // an error: the actor was stopped by force
    }

    pub fn is_closed(&self) -> bool {
        *self.finished.borrow() || self.finished.has_changed().is_err()
    }

    /// Confirm what arrived (or the peers' last messages would look withheld), then hang up.
    ///
    /// What waits for new keys is still sent if they come within [`SEND_ON_CLOSE`];
    /// if not, the user is told.
    ///
    /// Always returns within `close_timeout` and a few seconds: if the actor
    /// is stuck (say, writing to a relay that stopped reading), it is stopped.
    pub async fn close(&self) {
        let (done, wait) = oneshot::channel();
        let orderly = async {
            if self.commands.send(Command::Close { done }).is_ok() {
                let _ = wait.await;
            }
            self.closed().await;
        };
        tokio::pin!(orderly);
        let mut late = tokio::time::timeout(self.close_limit, &mut orderly).await.is_err();
        if late && self.finishing.load(Ordering::SeqCst) {
            late = tokio::time::timeout(SEND_ON_CLOSE, &mut orderly).await.is_err();
        }
        if late {
            for task in self.tasks.iter() {
                task.abort();
            }
            self.closed().await;
        }
    }

    /// As [`close`](Self::close), but the user is told which messages were not
    /// confirmed or not sent: for a connection that Chatty ends, not the user.
    pub async fn close_and_report(&self) {
        self.report.store(true, Ordering::SeqCst);
        self.close().await;
    }
}

fn bucket((rate, burst): (f64, u32)) -> TokenBucket {
    TokenBucket::new(rate, burst)
}

/// Read messages and hand them to the actor, waiting while its backlog is full.
///
/// Every message shows the relay is there. Once it has sent a ping (it then
/// sends one every minute), silence for `idle` means the connection is dead.
/// A relay that never pings gets no deadline.
async fn read_loop<R: AsyncRead + Unpin>(
    mut reader: FrameReader<R>,
    incoming: mpsc::Sender<Result<Message, ProtocolError>>,
    idle: Duration,
) {
    loop {
        let message = reader.receive().await;
        if message == Ok(Message::Ping) {
            reader.read_timeout = Some(idle);
            continue; // only a sign of life
        }
        let stop = message.is_err();
        if incoming.send(message).await.is_err() || stop {
            return;
        }
    }
}

// --- one peer's session ------------------------------------------------------------------

/// The counter of an unconfirmed message: `None` for one carried over from the replaced session.
type Sent = (Option<u64>, Instant);

/// A session with one peer, and what is known about delivery on it.
///
/// After a re-key the replaced session is kept for *receiving only*: the
/// peer may have sent messages in it before it switched. It is dropped at
/// the first message in the new session (the relay keeps each sender's
/// messages in order, so none can follow) or after a grace period.
struct Link {
    id: u64,
    session: Session,
    started: Instant,
    /// The same by the clock on the wall, which goes on while the computer sleeps.
    started_at: SystemTime,
    /// Something waits because this session was spent: it stays so, even if the clock is set back.
    given_up: bool,
    /// Messages received from counter 0 on, with none missing.
    received: u64,
    /// Our texts not confirmed yet.
    unconfirmed: VecDeque<Sent>,
    /// We owe the peer a message that carries `acked`.
    ack_due: bool,
    /// File parts received since we last sent `acked`.
    files_unacked: usize,
    ack_timer: bool,
    /// The same for file parts whose ack was over the pace.
    file_ack_timer: bool,
    confirm_generation: u64,
    /// So many of our messages may be on the way while a file is sent (see `pace`).
    window: usize,
    /// When the peer last confirmed any.
    confirmed: Instant,
    /// Announced in our first message.
    prev_sent: Option<u64>,
    /// Compared with the peer's announcement.
    prev_received: Option<u64>,
    /// The replaced session had itself replaced one, whose announcement never
    /// came: what is missing from that one is not in the peer's count.
    prev_unchecked: bool,
    /// The peer's first message here announced its prev_sent.
    peer_continued: bool,
    /// The replaced session, receive-only, until `previous_until`.
    previous: Option<Session>,
    previous_until: Instant,
    /// Unconfirmed texts of the replaced session that nothing can confirm now.
    stranded: usize,
    /// The relay said the peer went offline. Only the relay's word, so the
    /// session and its accounting are kept (a lying relay must not be able
    /// to erase them), but nothing new is sent on it: the next message
    /// starts a handshake, and the new session replaces this one as in a re-key.
    stale: bool,
    /// When we last tried to renew it because a helper key runs out.
    renewed: Option<Instant>,
}

impl Link {
    fn new(id: u64, session: Session, replaced: Option<Link>, grace: Duration) -> Link {
        let started = Instant::now();
        let mut link = Link {
            id,
            session,
            started,
            started_at: SystemTime::now(),
            given_up: false,
            received: 0,
            unconfirmed: VecDeque::new(),
            ack_due: false,
            files_unacked: 0,
            ack_timer: false,
            file_ack_timer: false,
            confirm_generation: 0,
            window: FILE_ACK_EVERY,
            confirmed: started,
            prev_sent: None,
            prev_received: None,
            prev_unchecked: false,
            peer_continued: false,
            previous: None,
            previous_until: started,
            stranded: 0,
            stale: false,
            renewed: None,
        };
        if let Some(replaced) = replaced {
            link.window = replaced.window;
            link.confirmed = replaced.confirmed;
            link.prev_sent = Some(replaced.session.next_send_counter());
            // Our first message here announces prev_sent. Once the peer acks it,
            // the peer has either received these or been told they are missing,
            // provided the peer still had the replaced session to compare with.
            // That covers texts carried into the replaced session only if the
            // peer showed it had the session before too; the others are stranded.
            let carried: Vec<Instant> = replaced
                .unconfirmed
                .iter()
                .filter(|(counter, _)| counter.is_some() || replaced.peer_continued)
                .map(|(_, sent)| *sent)
                .collect();
            link.stranded = replaced.unconfirmed.len() - carried.len();
            link.unconfirmed.extend(carried.into_iter().map(|sent| (None, sent)));
            // The first message that arrives retires the session before.
            let unheard = replaced.session.next_receive_counter() == 0;
            link.prev_unchecked = unheard && (replaced.prev_unchecked || replaced.prev_sent.is_some());
            link.previous = Some(replaced.session);
            link.previous_until = started + grace;
            if grace.is_zero() {
                link.retire_previous();
            }
        }
        link
    }

    /// Texts carried over wait for the peer to show it continued the session.
    fn awaiting_peer(&self) -> bool {
        !self.peer_continued && self.unconfirmed.iter().any(|(counter, _)| counter.is_none())
    }

    /// Time asleep counts, unless the clock was set back.
    fn age(&self) -> Duration {
        self.started.elapsed().max(self.started_at.elapsed().unwrap_or_default())
    }

    /// Time to renew the keys.
    fn due(&self, options: &Options) -> bool {
        self.session.next_send_counter() >= options.rekey_after_messages || self.age() >= options.rekey_after
    }

    /// Past the time to renew the keys: nothing the user writes is sent with
    /// these any more. Messages in a row have as much room again, so that they
    /// need not wait for a handshake that is under way.
    fn spent(&self, options: &Options) -> bool {
        self.given_up
            || self.session.next_send_counter() >= options.rekey_after_messages.saturating_mul(2)
            || self.age() >= options.rekey_after
    }

    fn acked(&self) -> Option<u64> {
        self.received.checked_sub(1)
    }

    /// The peer confirmed `count` messages, the first of them sent at `sent`:
    /// let no more be on the way than it confirms in `ahead`.
    ///
    /// On a slow connection, more would wait so long that they look withheld,
    /// and a handshake behind them would take too long to renew the keys.
    fn pace(&mut self, count: usize, sent: Instant, ahead: Duration) {
        // They arrive one after the other, so these took the time since the ones before.
        let took = sent.max(self.confirmed).elapsed();
        self.confirmed = Instant::now();
        let window = count as f64 * ahead.as_secs_f64() / took.as_secs_f64();
        self.window = (window as usize).max(FILE_ACK_EVERY); // or the peer would wait to confirm them
    }

    /// Returns (in the current session?, the counter expected there, plaintext).
    ///
    /// Tries the current session first, then the previous one. Authenticated
    /// encryption means only the right one can succeed.
    fn decrypt(&mut self, counter: u64, ciphertext: &[u8], ad: &[u8]) -> Result<(bool, u64, Vec<u8>), ()> {
        let expected = self.session.next_receive_counter();
        match self.session.decrypt(counter, ciphertext, ad) {
            Ok(plaintext) => {
                self.retire_previous(); // the peer has switched
                if counter == self.received {
                    self.received += 1;
                }
                Ok((true, expected, plaintext))
            }
            Err(_) => {
                if self.previous.is_none() || Instant::now() >= self.previous_until {
                    self.retire_previous();
                    return Err(());
                }
                let previous = self.previous.as_mut().expect("checked");
                let expected = previous.next_receive_counter();
                let plaintext = previous.decrypt(counter, ciphertext, ad).map_err(|_| ())?;
                Ok((false, expected, plaintext))
            }
        }
    }

    fn retire_previous(&mut self) {
        if let Some(previous) = self.previous.take() {
            // Counts messages reported missing too, so nothing is reported twice.
            self.prev_received = Some(previous.next_receive_counter());
        }
    }
}

/// A handshake we started, waiting for the peer's Reply.
struct Pending {
    id: u64,
    handshake: Handshake,
}

/// A peer's Init we answered, waiting for its Confirm. Until then the
/// session we already had with the peer is left alone: the Init may be an
/// old one a relay kept, and only the Confirm proves the peer is there.
struct Responding {
    id: u64,
    responder: Responder,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Timer {
    Ping,
    /// Renew what the helper keys opened, or end it.
    Lasts,
    /// Tell friends what arrived in groups, and the user what did not.
    Checks,
    Ack {
        peer: String,
        link: u64,
    },
    Confirm {
        peer: String,
        link: u64,
        generation: u64,
    },
    HandshakeOverdue {
        peer: String,
        handshake: u64,
    },
    ConfirmOverdue {
        peer: String,
        handshake: u64,
    },
    /// The grace period of the replaced session is over.
    Retire {
        peer: String,
        link: u64,
    },
    FileAck {
        peer: String,
        link: u64,
    },
    Answer {
        peer: String,
    },
    Flush {
        peer: String,
        link: u64,
    },
}

// --- the actor ----------------------------------------------------------------------------

struct Actor {
    username: String,
    /// Every handshake is signed for the relay's name in it.
    login: OpenLogin,
    identity: Arc<Signer>,
    contacts: Arc<dyn Contacts>,
    listener: Arc<dyn Listener>,
    inbox: Option<FileInbox>,
    options: Options,
    writer: Writer,
    closing: bool,
    /// Say what is not confirmed even when closing (see [`Client::close_and_report`]).
    report: Arc<AtomicBool>,
    finishing: Arc<AtomicBool>,
    /// The connection failed while writing: stop.
    broken: bool,
    links: HashMap<String, Link>,
    pending: HashMap<String, Pending>,
    /// At most one per peer: a newer Init replaces it.
    responding: HashMap<String, Responding>,
    file_acks: TokenBucket,
    answers: TokenBucket,
    answers_to: HashMap<String, TokenBucket>,
    /// The pace of what leaves the outbox.
    queued: TokenBucket,
    /// The newest Init of a peer who sent more than [`ANSWERS_PER_PEER`]: answered a little later.
    unanswered: HashMap<String, Init>,
    /// What waits for a session, or for the renewal of one that is spent.
    outbox: HashMap<String, VecDeque<ChatBody>>,
    /// The key each peer's state above belongs to.
    keys: HashMap<String, PublicIdentity>,
    /// Warnings a relay could trigger at will, each at most once per [`NOTICE_INTERVAL`]:
    /// per contact for messages that do not decrypt, and for invalid handshakes,
    /// and once for all strangers.
    undecryptable: Limiter,
    invalid_handshake: Limiter,
    strangers: Limiter,
    /// Per kind of notice (see [`NOTICES_PER_WINDOW`]): since when they are counted, and how many.
    told: HashMap<(&'static str, String), (Instant, u32)>,
    timers: BinaryHeap<Reverse<(Instant, u64, Timer)>>,
    next_id: u64,
    /// File parts waiting for room in a recipient's window, oldest first.
    parked: VecDeque<Parked>,
    /// The files that we sent last.
    sending: VecDeque<Sending>,
    /// What arrived in groups, here and on your other connections, and this one's number there.
    checks: Arc<GroupCheck>,
    connection: u64,
}

/// A file that we send.
struct Sending {
    transfer: [u8; 16],
    /// As they see it, until its last part was sent: after that nothing here needs to know what you sent.
    name: Option<String>,
    to: Vec<String>,
    /// Who of them wants no more of it.
    stopped: Vec<String>,
}

/// Between two tries to renew a session whose helper key runs out within the hour, or has.
const RENEW_AGAIN: Duration = Duration::from_secs(10 * 60);
const RENEW_AGAIN_LATE: Duration = Duration::from_secs(60);

/// Files remembered that we sent, in case somebody does not want them.
const SENT_REMEMBERED: usize = 64;

/// Said to whoever sends a file that is refused: never why, as that is not theirs to know.
const NO_MORE_FILES: &str = "takes no more files right now";

/// When something was last allowed, per key: at most once per [`NOTICE_INTERVAL`].
#[derive(Default)]
struct Limiter(HashMap<String, Instant>);

impl Limiter {
    fn allow(&mut self, key: &str) -> bool {
        let now = Instant::now();
        if self.0.get(key).is_some_and(|last| now < *last + NOTICE_INTERVAL) {
            return false;
        }
        self.0.insert(key.to_owned(), now);
        true
    }

    fn forget(&mut self, key: &str) {
        self.0.remove(key);
    }
}

impl Drop for Actor {
    /// Closing took too long, and the actor was stopped where it was.
    fn drop(&mut self) {
        if self.report.load(Ordering::SeqCst) {
            self.report_lost();
        }
        self.report_unsent("the connection takes no more messages");
        self.links.clear();
        self.tell_sessions();
    }
}

/// A file part waiting to be sent (see `Options::file_window`).
struct Parked {
    recipients: Vec<String>,
    body: ChatBody,
    index: u64,
    reply: oneshot::Sender<Result<(), ClientError>>,
}

impl Actor {
    async fn run(&mut self, mut incoming: mpsc::Receiver<Result<Message, ProtocolError>>, mut commands: mpsc::UnboundedReceiver<Command>) {
        let mut close_done = None;
        while !self.broken {
            let wake = self.next_wake();
            tokio::select! {
                message = incoming.recv() => match message {
                    Some(Ok(message)) => self.handle(message).await,
                    Some(Err(e)) => {
                        let reason = match e {
                            ProtocolError::Closed(why) if why == "read timed out" => " (nothing came any more)".to_owned(),
                            ProtocolError::Closed(_) => String::new(),
                            other => format!(" ({other})"),
                        };
                        self.listener.on_notice(&format!("disconnected{reason}"));
                        break;
                    }
                    None => break,
                },
                command = commands.recv() => match command {
                    Some(Command::Send { recipients, body, reply }) => {
                        let result = self.send_text(&recipients, body).await;
                        let _ = reply.send(result);
                    }
                    Some(Command::FilePart { recipients, body, index, reply }) => {
                        self.parked.push_back(Parked { recipients, body, index, reply });
                    }
                    Some(Command::StartSession { peer, reply }) => {
                        let result = match self.current_key(&peer) {
                            None => Err(ClientError(format!("not verified contacts: {peer}"))),
                            Some(_) if self.usable(&peer) => Ok(()),
                            Some(_) => self.start_handshake(&peer).await,
                        };
                        let _ = reply.send(result);
                    }
                    Some(Command::Close { done }) => {
                        self.closing = true;
                        self.finish(&mut incoming).await;
                        close_done = Some(done);
                        break;
                    }
                    None => {
                        self.closing = true; // nobody is left to use it
                        break;
                    }
                },
                _ = sleep_until(wake.unwrap_or_else(far_future)), if wake.is_some() => self.fire_timers().await,
            }
            self.send_parked().await;
        }
        for parked in self.parked.drain(..) {
            let _ = parked.reply.send(Err(ClientError("not connected".into())));
        }
        if self.broken {
            self.listener.on_notice("disconnected");
        }
        if !self.closing || self.broken || self.report.load(Ordering::SeqCst) {
            self.report_lost();
        }
        self.report_unsent("you left before a secure session was ready");
        self.closing = true;
        self.links.clear();
        if let Some(inbox) = self.inbox.as_mut() {
            inbox.discard("the chat ended", None);
        }
        self.writer.close().await;
        if let Some(done) = close_done {
            let _ = done.send(());
        }
    }

    fn next_wake(&self) -> Option<Instant> {
        let timer = self.timers.peek().map(|Reverse((at, _, _))| *at);
        let inbox = self.inbox.as_ref().and_then(FileInbox::next_deadline);
        match (timer, inbox) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn new_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn schedule(&mut self, after: Duration, timer: Timer) {
        let seq = self.new_id();
        self.timers.push(Reverse((Instant::now() + after, seq, timer)));
    }

    async fn fire_timers(&mut self) {
        let now = Instant::now();
        if let Some(inbox) = self.inbox.as_mut() {
            inbox.expire(now);
        }
        while self.timers.peek().is_some_and(|Reverse((at, _, _))| *at <= now) {
            let Reverse((_, _, timer)) = self.timers.pop().expect("peeked");
            match timer {
                Timer::Ping => {
                    self.write(&Message::Ping).await.ok();
                    self.schedule(self.options.ping_interval, Timer::Ping);
                }
                Timer::Lasts => {
                    self.renew_or_end().await;
                    self.schedule(self.options.look_every, Timer::Lasts);
                }
                Timer::Checks => {
                    self.send_checks().await;
                    self.checks.overdue(Instant::now());
                    self.schedule_checks();
                }
                Timer::Ack { peer, link } => self.ack_timer_fired(&peer, link).await,
                Timer::Confirm { peer, link, generation } => self.confirmation_overdue(&peer, link, generation).await,
                Timer::HandshakeOverdue { peer, handshake } => self.handshake_overdue(&peer, handshake),
                Timer::ConfirmOverdue { peer, handshake } => self.confirm_overdue(&peer, handshake).await,
                Timer::Retire { peer, link: id } => {
                    if let Some(link) = self.links.get_mut(&peer).filter(|link| link.id == id) {
                        link.retire_previous();
                    }
                }
                Timer::FileAck { peer, link: id } => {
                    if let Some(link) = self.links.get_mut(&peer).filter(|link| link.id == id) {
                        link.file_ack_timer = false;
                        if link.files_unacked > 0 {
                            self.ack_files(&peer).await;
                        }
                    }
                }
                Timer::Flush { peer, link: id } => {
                    self.current_key(&peer); // they may have been removed meanwhile
                    if self.links.get(&peer).is_some_and(|link| link.id == id) {
                        self.flush(&peer, id).await;
                    }
                }
                Timer::Answer { peer } => {
                    if let Some(init) = self.unanswered.remove(&peer) {
                        self.on_init(&peer, init).await;
                    }
                }
            }
        }
    }

    /// Nothing outlasts the helper keys that opened it, neither the login nor a session, however quiet it is: or
    /// whoever stole one would only have to stay. With a new helper key of ours they are renewed in time. The
    /// friend does the same with theirs.
    async fn renew_or_end(&mut self) {
        let (now, until) = (self.identity.now(), self.identity.signs_until());
        if self.login.lasts.is_over(now) {
            self.broken = true; // as when it is lost
            return;
        }
        if self.login.lasts.is_due(until, now) {
            let payload = |by: &_| self.login.signed().visitor_payload(&self.login.theirs, self.identity.public(), &self.username, by);
            if let Ok(proof) = self.identity.sign(payload) {
                let renewal = Message::Auth { username: self.username.clone(), identity: *self.identity.public().raw(), proof };
                if self.write(&renewal).await.is_ok() {
                    self.login.lasts.renew_ours(&proof, now);
                }
            }
        }
        let peers: Vec<String> = self.links.keys().cloned().collect();
        for peer in peers {
            if self.current_key(&peer).is_none() {
                continue; // removed just now
            }
            let Some(link) = self.links.get_mut(&peer).filter(|link| !link.stale) else { continue };
            let Some(lasts) = link.session.lasts().filter(|lasts| lasts.is_due(until, now)) else { continue };
            let pause = if lasts.is_late(now) { RENEW_AGAIN_LATE } else { RENEW_AGAIN };
            if link.renewed.is_none_or(|last| last.elapsed() >= pause) {
                link.renewed = Some(Instant::now());
                let _ = self.renew(&peer).await;
            }
        }
    }

    /// The relay's owner signed this login again, with a new helper key. Anything else is ignored: the login then ends in its time.
    fn on_challenge(&mut self, nonce: [u8; 32], server: &str, proof: &Proof) {
        let (login, now) = (&self.login, self.identity.now());
        let theirs = nonce == login.theirs && server == login.server;
        if theirs && proof.check(&login.owner, now, |by| login.signed().owner_payload(&nonce, by)).is_ok() {
            self.login.lasts.renew_theirs(proof, now);
        }
    }

    /// Send one message; a failed write ends the connection.
    async fn write(&mut self, message: &Message) -> Result<(), ClientError> {
        if self.broken {
            return Err(ClientError("not connected".into()));
        }
        // Until the frame is out whole: closing may give up on it midway, and nothing can follow then.
        self.broken = true;
        let sent = match tokio::time::timeout(self.options.write_timeout, self.writer.send(message)).await {
            Ok(sent) => sent,
            Err(_) => Err(ProtocolError::Closed("the connection takes no more messages".into())),
        };
        match sent {
            Ok(()) => {
                self.broken = false;
                Ok(())
            }
            Err(ProtocolError::Invalid(e)) => {
                self.broken = false; // refused before any of it was sent
                Err(ClientError(e))
            }
            // A frame cut off midway, or none: either way the stream is unusable.
            Err(e) => Err(ClientError(format!("not connected: {e}"))),
        }
    }

    async fn handle(&mut self, message: Message) {
        match message {
            Message::Offer { peer, step } => match step {
                Step::Init(init) => self.on_init(&peer, init).await,
                Step::Reply(reply) => self.on_reply(&peer, reply).await,
                Step::Confirm(confirm) => self.on_confirm(&peer, confirm).await,
            },
            Message::Cipher { peer, counter, ciphertext } => self.on_cipher(&peer, counter, &ciphertext).await,
            Message::Undeliverable { peer } => self.on_undeliverable(&peer),
            Message::Challenge { nonce, server, proof } => self.on_challenge(nonce, &server, &proof),
            // Anyone running a relay can write anything here: never shown like Chatty's own notices.
            Message::Error { reason } => {
                let said = protocol::printable(&reason, 120);
                self.notice_some("error", "", &format!("the relay says (not verified, may be false): {said}"));
            }
            _ => {} // nothing else is meant for a logged-in client
        }
    }

    // --- sending ----------------------------------------------------------------

    /// Before hanging up: confirm what arrived, and send what waits for a
    /// handshake if that completes in time.
    async fn finish(&mut self, incoming: &mut mpsc::Receiver<Result<Message, ProtocolError>>) {
        let limit = self.options.close_timeout;
        let _ = tokio::time::timeout(limit, self.send_owed_acks()).await;
        if self.is_sending() {
            self.finishing.store(true, Ordering::SeqCst);
            let _ = tokio::time::timeout(SEND_ON_CLOSE, self.send_queued(incoming)).await;
            let _ = tokio::time::timeout(limit, self.send_owed_acks()).await; // for what arrived meanwhile
        }
    }

    /// Something queued is on its way out, or waits for a handshake that may still come.
    fn is_sending(&self) -> bool {
        !self.broken && self.outbox.keys().any(|peer| self.is_queued(peer) && !self.gone(peer))
    }

    async fn send_queued(&mut self, incoming: &mut mpsc::Receiver<Result<Message, ProtocolError>>) {
        while self.is_sending() {
            let wake = self.next_wake().unwrap_or_else(far_future);
            tokio::select! {
                message = incoming.recv() => match message {
                    Some(Ok(message)) => self.handle(message).await,
                    _ => return,
                },
                _ = sleep_until(wake) => self.fire_timers().await,
            }
        }
    }

    async fn send_owed_acks(&mut self) {
        let peers: Vec<String> = self.links.keys().cloned().collect();
        for peer in peers {
            self.send_ack(&peer).await;
        }
    }

    /// Send the parked file parts whose recipients all have room, the oldest
    /// first. One that must wait holds up no other: each file has one part here
    /// at a time ([`Client::send_file`]), so its parts stay in order.
    async fn send_parked(&mut self) {
        let mut next = 0;
        while let Some(parked) = self.parked.get(next) {
            let must_wait = |peer: &String| self.in_flight(peer) >= self.file_window(peer) && !self.gone(peer);
            let wanted = |peer: &&String| !self.stopped(&parked.body, peer);
            if !self.broken && parked.recipients.iter().filter(wanted).any(must_wait) {
                next += 1;
                continue;
            }
            let Parked { recipients, body, index, reply } = self.parked.remove(next).expect("looked at");
            let result = self.file_part(&recipients, body, index).await;
            let _ = reply.send(result);
        }
    }

    /// We have a session with `peer`, and nobody said they went offline.
    fn usable(&self, peer: &str) -> bool {
        self.links.get(peer).is_some_and(|link| !link.stale)
    }

    /// Whether what the user writes to `peer` can go out on the session we have.
    fn ready(&self, peer: &str) -> bool {
        self.links.get(peer).is_some_and(|link| !link.stale && !link.spent(&self.options))
    }

    /// Nothing reaches `peer` now: the relay said they went offline, or they
    /// did not answer our last handshake.
    fn gone(&self, peer: &str) -> bool {
        if self.handshaking(peer) {
            return false;
        }
        match self.links.get(peer) {
            // A spent session that something waits for already is being renewed, or will be (see `renew`).
            Some(link) if !link.stale => link.spent(&self.options) && self.is_queued(peer) && !link.awaiting_peer(),
            _ => true,
        }
    }

    fn is_queued(&self, peer: &str) -> bool {
        self.outbox.get(peer).is_some_and(|queued| !queued.is_empty())
    }

    /// Messages to `peer` that are queued or not yet confirmed.
    fn in_flight(&self, peer: &str) -> usize {
        let queued = self.outbox.get(peer).map_or(0, VecDeque::len);
        queued + self.links.get(peer).map_or(0, |link| link.unconfirmed.len())
    }

    /// Messages to `peer` that may be on the way while a file is sent.
    fn file_window(&self, peer: &str) -> usize {
        self.links.get(peer).map_or(FILE_ACK_EVERY, |link| link.window).min(self.options.file_window)
    }

    async fn file_part(&mut self, recipients: &[String], body: ChatBody, index: u64) -> Result<(), ClientError> {
        let transfer = body.file.as_ref().map(|part| part.transfer);
        let result = self.next_part(recipients, body, index).await;
        if result.is_err() {
            // (no more of it is sent)
            self.sending.iter_mut().filter(|file| Some(file.transfer) == transfer).for_each(|file| file.name = None);
        }
        result
    }

    async fn next_part(&mut self, recipients: &[String], body: ChatBody, index: u64) -> Result<(), ClientError> {
        if let Some(part) = &body.file {
            if index == 0 {
                let new = Sending { transfer: part.transfer, name: Some(part.name.clone()), to: recipients.to_vec(), stopped: Vec::new() };
                self.sending.push_back(new);
                if self.sending.len() > SENT_REMEMBERED {
                    self.sending.pop_front();
                }
            }
            if let Some(file) = self.sending.iter_mut().find(|file| file.transfer == part.transfer) {
                if part.last() {
                    file.name = None;
                }
            }
        }
        let recipients: Vec<String> = recipients.iter().filter(|to| !self.stopped(&body, to)).cloned().collect();
        if recipients.is_empty() {
            let who = self.sending.iter().find(|file| body.file.as_ref().is_some_and(|part| part.transfer == file.transfer));
            return Err(ClientError(format!("{} {NO_MORE_FILES}", who.map(|file| file.stopped.join(", ")).unwrap_or_default())));
        }
        let recipients = recipients.as_slice();
        let gone: Vec<&str> = recipients.iter().filter(|r| index > 0 && self.gone(r)).map(String::as_str).collect();
        if !gone.is_empty() {
            // The relay said they went offline, or they never answered.
            return Err(ClientError(format!("{} cannot be reached any more", gone.join(", "))));
        }
        // A file goes on only while everyone gets it.
        let failed = self.send_to(recipients, body).await?;
        failed.into_iter().next().map_or(Ok(()), |(_, error)| Err(error))
    }

    /// Whether `peer` wants no more of the file that `body` is a part of.
    fn stopped(&self, body: &ChatBody, peer: &str) -> bool {
        let transfer = body.file.as_ref().map(|part| part.transfer);
        self.sending.iter().any(|file| Some(file.transfer) == transfer && file.stopped.iter().any(|name| name == peer))
    }

    /// `peer` does not save the file `transfer`. If more of it is to be sent, and to nobody else, that fails and says it.
    fn on_stop(&mut self, peer: &str, transfer: [u8; 16]) {
        let Some(file) = self.sending.iter_mut().find(|file| file.transfer == transfer) else { return };
        if !file.to.iter().any(|name| name == peer) || file.stopped.iter().any(|name| name == peer) {
            return; // not sent to them, or known already
        }
        file.stopped.push(peer.to_owned());
        if file.name.is_none() || file.stopped.len() < file.to.len() {
            let name = file.name.as_deref().unwrap_or("a file that you sent");
            let text = format!("{peer} did not get {name}: {peer} {NO_MORE_FILES}");
            self.listener.on_notice(&text);
        }
    }

    /// Send a text. An error means nobody was sent it; who alone was not is said in a notice.
    async fn send_text(&mut self, recipients: &[String], body: ChatBody) -> Result<(), ClientError> {
        let failed = self.send_to(recipients, body).await?;
        if failed.len() == recipients.len() {
            return failed.into_iter().next().map_or(Ok(()), |(_, error)| Err(error));
        }
        for (peer, error) in failed {
            self.listener.on_notice(&not_sent_to(&[peer], &error));
        }
        Ok(())
    }

    /// Send `body` to each recipient, if all are verified contacts. Returns
    /// those it could not be sent to: one of them keeps nobody else waiting.
    async fn send_to(&mut self, recipients: &[String], body: ChatBody) -> Result<Vec<(String, ClientError)>, ClientError> {
        let unknown: Vec<&str> = recipients.iter().filter(|r| self.current_key(r).is_none()).map(String::as_str).collect();
        if !unknown.is_empty() {
            return Err(ClientError(format!("not verified contacts: {}", unknown.join(", "))));
        }
        if self.broken {
            return Err(ClientError("not connected".into()));
        }
        let mut failed = Vec::new();
        for peer in recipients {
            if let Err(error) = self.send_body(peer, body.clone()).await {
                if self.broken {
                    return Err(error); // what is not confirmed is reported as the connection ends
                }
                failed.push((peer.clone(), error));
            }
        }
        Ok(failed)
    }

    async fn send_body(&mut self, peer: &str, body: ChatBody) -> Result<(), ClientError> {
        let ready = self.ready(peer);
        if ready && !self.is_queued(peer) {
            return self.transmit(peer, body).await;
        }
        let outbox = self.outbox.entry(peer.to_owned()).or_default();
        if outbox.len() >= MAX_OUTBOX {
            return Err(ClientError(format!("too many unsent messages for {peer}")));
        }
        outbox.push_back(body);
        if ready {
            return Ok(()); // those before it are on their way (see `flush`)
        }
        if let Some(link) = self.links.get_mut(peer) {
            link.given_up = true;
        }
        self.renew(peer).await
    }

    fn schedule_checks(&mut self) {
        let part = 0.5 + f64::from(u16::from_le_bytes(random_bytes())) / 65536.0;
        self.schedule(self.options.check_delay.mul_f64(part), Timer::Checks);
    }

    /// Tell each friend we have a session with what arrived in the groups we share: one
    /// message each at a time. No session is started or renewed only for this.
    async fn send_checks(&mut self) {
        let due = |peer: &&String| self.ready(peer) && !self.is_queued(peer) && self.checks.waits_for(peer);
        let peers: Vec<String> = self.links.keys().filter(due).cloned().collect();
        for peer in peers {
            if self.current_key(&peer).is_none() {
                continue; // removed just now
            }
            if !self.queued.allow() {
                return; // the others next time
            }
            let Some((group, items)) = self.checks.take(&peer, Instant::now()) else { continue };
            if let Ok(body) = ChatBody::check(&group, items) {
                let _ = self.transmit(&peer, body).await;
            }
        }
    }

    /// Whom we have a session with has changed.
    fn tell_sessions(&self) {
        let with = self.links.keys().filter(|peer| self.usable(peer)).cloned().collect();
        self.checks.sessions(self.connection, with, Instant::now());
    }

    /// Start the handshake that queued messages wait for. A spent session is
    /// not replaced while texts carried over wait for the peer (see
    /// `transmit`): then this is called again once the peer has shown it
    /// continued, or their time is up (`confirmation_overdue`).
    async fn renew(&mut self, peer: &str) -> Result<(), ClientError> {
        if self.links.get(peer).is_some_and(|link| !link.stale && link.awaiting_peer()) {
            return Ok(());
        }
        self.start_handshake(peer).await
    }

    /// Encrypt and send `body` with the accounting it carries.
    async fn transmit(&mut self, peer: &str, mut body: ChatBody) -> Result<(), ClientError> {
        let ad = associated_data(&self.username, peer);
        let link = self.links.get_mut(peer).ok_or_else(|| ClientError("no session".into()))?;
        let first = link.session.next_send_counter() == 0;
        body.acked = link.acked();
        body.prev_sent = if first { link.prev_sent } else { None };
        let plaintext = seal_body(&body).map_err(|e| ClientError(e.to_string()))?;
        let (counter, ciphertext) = link.session.encrypt(&plaintext, &ad).map_err(|e| ClientError(e.0))?;
        link.ack_due = false; // this message carries the ack
        link.files_unacked = 0;
        // Texts carried over from the replaced session are confirmed only once
        // the peer shows it had that session (see Link). Replacing this one
        // before then would strand them, and report them falsely as
        // unconfirmed, so a routine re-key waits: at most until they run out
        // of time, when the re-key happens anyway.
        let rekey = link.due(&self.options) && !link.awaiting_peer();
        if !body.is_automatic() {
            link.unconfirmed.push_back((Some(counter), Instant::now()));
            self.watch_confirmations(peer);
        }
        self.write(&Message::Cipher { peer: peer.to_owned(), counter, ciphertext }).await?;
        if !self.closing && rekey {
            self.start_handshake(peer).await?; // keep sending on this session until it completes
        }
        Ok(())
    }

    /// Start using a new session, and send what waited for it.
    ///
    /// The initiator switches when the Reply arrives, before it sends the
    /// Confirm, so after the Confirm nothing from it can follow in the
    /// replaced session: the responder stops accepting that session at once,
    /// which would otherwise only help someone holding its (stolen) keys. The
    /// responder switches only at the Confirm, so the initiator keeps the
    /// replaced session for receiving until the responder's first message in
    /// the new one, or the grace period.
    async fn install(&mut self, peer: &str, session: Session, initiator: bool) {
        let replaced = self.links.remove(peer);
        let grace = if initiator { self.options.old_session_grace } else { Duration::ZERO };
        let id = self.new_id();
        let link = Link::new(id, session, replaced, grace);
        let (stranded, waiting) = (link.stranded, !link.unconfirmed.is_empty());
        self.links.insert(peer.to_owned(), link);
        self.tell_sessions();
        if stranded > 0 {
            self.report_unconfirmed(peer, stranded, &format!("the session was renewed before {peer} could confirm them"));
        }
        if waiting {
            // Announce prev_sent soon, even with nothing to say.
            self.owe_ack(peer, Duration::ZERO);
            self.watch_confirmations(peer);
        }
        if !grace.is_zero() {
            self.schedule(grace, Timer::Retire { peer: peer.to_owned(), link: id });
        }
        self.flush(peer, id).await;
    }

    /// Send what waits for `peer` on the new session `link`, the rest a little later when it is much.
    async fn flush(&mut self, peer: &str, link: u64) {
        // One at a time: whatever ends this early, the rest is still there to be reported.
        while !self.broken && self.is_queued(peer) {
            if !self.ready(peer) {
                if let Some(link) = self.links.get_mut(peer) {
                    link.given_up = true;
                }
                let _ = self.renew(peer).await;
                return;
            }
            if !self.queued.allow() {
                self.schedule(Duration::from_secs_f64(1.0 / QUEUED.0), Timer::Flush { peer: peer.to_owned(), link });
                return;
            }
            let Some(body) = self.outbox.get_mut(peer).and_then(VecDeque::pop_front) else { return };
            if let Err(error) = self.transmit(peer, body).await {
                if !self.broken {
                    self.listener.on_notice(&format!("1 message(s) to {peer} not sent: {error}"));
                }
            }
        }
    }

    /// Start a handshake with `peer`, unless one of ours is under way.
    ///
    /// One that the peer started does not count: it may be an old one that the
    /// relay plays back, over and over, and it must not hold ours up. If it is
    /// real, whichever is completed first counts, for both sides (see `on_init`).
    async fn start_handshake(&mut self, peer: &str) -> Result<(), ClientError> {
        if self.pending.contains_key(peer) {
            return Ok(());
        }
        let key = *self.keys.get(peer).ok_or_else(|| ClientError(format!("not verified contacts: {peer}")))?;
        let (handshake, init) = Handshake::initiate(&self.identity, key, self.context(peer)).map_err(|e| ClientError(e.to_string()))?;
        let id = self.new_id();
        self.pending.insert(peer.to_owned(), Pending { id, handshake });
        self.schedule(self.options.confirm_timeout, Timer::HandshakeOverdue { peer: peer.to_owned(), handshake: id });
        self.write(&offer_message(peer, Step::Init(init))).await
    }

    /// What every handshake with `peer` is signed for.
    fn context(&self, peer: &str) -> Context {
        Context {
            version: protocol::PROTOCOL_VERSION,
            relay: self.login.server.clone(),
            own_name: self.username.clone(),
            peer_name: peer.to_owned(),
        }
    }

    /// A handshake with `peer` is under way, started by either side.
    fn handshaking(&self, peer: &str) -> bool {
        self.pending.contains_key(peer) || self.responding.contains_key(peer)
    }

    /// The peer's verified key right now, or None if they are no longer a contact.
    ///
    /// A session, pending handshake or outbox made for a different key is
    /// discarded first, so a removed or re-keyed contact never keeps working
    /// through old state. A session whose time is over ends here too.
    fn current_key(&mut self, peer: &str) -> Option<PublicIdentity> {
        let key = self.contacts.get(peer);
        if self.keys.get(peer) != key.as_ref() {
            let unconfirmed = self.links.get(peer).map_or(0, |link| link.unconfirmed.len());
            let lost = self.forget_key(peer, "their key was removed or changed in your contacts");
            if unconfirmed > 0 {
                self.report_unconfirmed(peer, unconfirmed, "their key was removed or changed in your contacts");
            }
            if lost > 0 {
                // The user thinks these went out.
                self.listener.on_notice(&format!(
                    "{lost} queued message(s) to {peer} were not sent: their key was removed or changed in your contacts"
                ));
            }
            if let Some(key) = key {
                self.keys.insert(peer.to_owned(), key);
            }
        }
        let now = self.identity.now();
        if let Some(link) = self.links.get_mut(peer).filter(|link| link.session.lasts().is_some_and(|lasts| lasts.is_over(now))) {
            // What was not confirmed is still reported, and what is missing found out with the next session.
            link.session.end();
            link.retire_previous();
            link.ack_due = false;
            if !std::mem::replace(&mut link.stale, true) {
                self.tell_sessions();
            }
        }
        key
    }

    /// The peer's key was removed or replaced: drop everything made with the
    /// old one. Returns how many queued messages were lost.
    fn forget_key(&mut self, peer: &str, reason: &str) -> usize {
        self.links.remove(peer); // its timers find it gone, and do nothing
        self.keys.remove(peer);
        self.undecryptable.forget(peer);
        self.invalid_handshake.forget(peer);
        self.answers_to.remove(peer);
        self.peer_offline(peer, reason)
    }

    /// The relay says the peer went offline: give up what waits on them (the
    /// handshake, queued messages, file transfers), so the user hears at once
    /// that it did not go out. Returns how many queued messages were lost.
    ///
    /// The relay's word is not proof, so what protects the user stays: the
    /// session's delivery accounting (a relay could otherwise erase the
    /// evidence of messages it withheld). The session is only marked stale,
    /// so the next message re-keys and the new session is checked against this one.
    fn peer_offline(&mut self, peer: &str, reason: &str) -> usize {
        if let Some(link) = self.links.get_mut(peer) {
            link.stale = true;
            link.unconfirmed.clear(); // reported by the caller
            link.confirm_generation += 1; // cancels the confirmation timer
            link.ack_due = false; // an ack would only bounce
        }
        if let Some(inbox) = self.inbox.as_mut() {
            inbox.discard(reason, Some(peer));
        }
        self.tell_sessions();
        self.pending.remove(peer);
        self.responding.remove(peer);
        self.unanswered.remove(peer);
        self.outbox.remove(peer).map_or(0, |queued| queued.len())
    }

    // --- receiving ---------------------------------------------------------------

    /// A message from `peer` that does not decrypt: warn, and re-key, at most once per [`NOTICE_INTERVAL`].
    ///
    /// A forced re-key restarts the counters, which would hide a gap from the
    /// check in `on_cipher`, so say here that messages may be gone. The relay
    /// can forge such messages at will, so it must not be able to flood the
    /// screen with warnings, or make us start handshake after handshake.
    async fn undecryptable(&mut self, peer: &str) {
        if !self.undecryptable.allow(peer) {
            return;
        }
        self.listener.on_notice(&format!(
            "WARNING: could not decrypt a message from {peer}; earlier messages may have been lost or withheld. \
             Re-establishing a secure session."
        ));
        let _ = self.start_handshake(peer).await;
    }

    /// Anyone can claim to be anyone through a relay: say so at most once per [`NOTICE_INTERVAL`].
    fn notice_stranger(&mut self, text: &str) {
        if self.strangers.allow("") {
            self.listener.on_notice(text);
        }
    }

    /// Show a notice that the relay, or `peer`, can cause as often as it likes.
    fn notice_some(&mut self, kind: &'static str, peer: &str, text: &str) {
        let now = Instant::now();
        let told = self.told.entry((kind, peer.to_owned())).or_insert((now, 0));
        if now >= told.0 + NOTICE_WINDOW {
            *told = (now, 0);
        }
        told.1 += 1;
        if told.1 <= NOTICES_PER_WINDOW {
            let more = if told.1 == NOTICES_PER_WINDOW { " (more like this are not shown for a minute)" } else { "" };
            self.listener.on_notice(&format!("{text}{more}"));
        }
    }

    /// The peer starts a handshake: answer it, but change nothing yet.
    async fn on_init(&mut self, peer: &str, init: Init) {
        let Some(key) = self.current_key(peer) else {
            self.notice_stranger(&format!("ignored a connection attempt from unknown user '{peer}'"));
            return;
        };
        if self.pending.contains_key(peer) && self.identity.public().raw() < key.raw() {
            // Both sides started at once: the side with the lower key stays the
            // initiator, and the peer answers our Init instead.
            return;
        }
        let own = self.answers_to.entry(peer.to_owned()).or_insert_with(|| bucket(ANSWERS_PER_PEER));
        if !own.allow() || !self.answers.allow() {
            // Later, and only the newest: it makes the others useless.
            if self.unanswered.insert(peer.to_owned(), init).is_none() {
                self.schedule(Duration::from_secs_f64(1.0 / ANSWERS_PER_PEER.0), Timer::Answer { peer: peer.to_owned() });
            }
            return;
        }
        self.unanswered.remove(peer);
        let (responder, reply) = match Responder::respond(&self.identity, key, self.context(peer), &init) {
            Ok(answer) => answer,
            Err(HandshakeError::Clock) => return self.warn_other_time(peer),
            Err(HandshakeError::Expired) => return, // they try again, and Chatty asks for your passphrase
            Err(_) => return self.warn_invalid_handshake(peer),
        };
        // Verified, so answer it. If we had started too, the peer ignores ours (see
        // above). Ours stays all the same, until the peer confirms this one: an
        // old one that the relay plays back must not be able to end ours.
        let id = self.new_id();
        self.responding.insert(peer.to_owned(), Responding { id, responder });
        self.schedule(self.options.confirm_timeout, Timer::ConfirmOverdue { peer: peer.to_owned(), handshake: id });
        let _ = self.write(&offer_message(peer, Step::Reply(reply))).await;
    }

    /// The peer answered our Init: switch to the new session, and confirm it.
    async fn on_reply(&mut self, peer: &str, reply: Reply) {
        if self.current_key(peer).is_none() {
            return; // we started nothing with a stranger
        }
        let Some(pending) = self.pending.get_mut(peer) else {
            return; // a late or replayed answer to a handshake we no longer have
        };
        let (session, confirm) = match pending.handshake.complete(&self.identity, &reply) {
            Ok(done) => done,
            Err(HandshakeError::Invalid) => return self.warn_invalid_handshake(peer),
            Err(HandshakeError::Clock) => return self.warn_other_time(peer),
            Err(_) => return, // it answers an older handshake: late or replayed, and harmless
        };
        self.pending.remove(peer);
        let confirm = offer_message(peer, Step::Confirm(confirm));
        if self.write(&confirm).await.is_ok() {
            self.install(peer, session, true).await;
        }
    }

    /// The peer confirmed the session we answered: it is live, so switch.
    async fn on_confirm(&mut self, peer: &str, confirm: Confirm) {
        if self.current_key(peer).is_none() {
            return;
        }
        let Some(responding) = self.responding.get_mut(peer) else {
            return; // late or replayed
        };
        match responding.responder.confirm(&confirm) {
            Ok(session) => {
                self.responding.remove(peer);
                self.pending.remove(peer); // both had started: this one it is
                self.install(peer, session, false).await;
            }
            Err(HandshakeError::Invalid) => self.warn_invalid_handshake(peer),
            Err(HandshakeError::Clock) => self.warn_other_time(peer),
            Err(_) => {} // it confirms an older answer of ours
        }
    }

    /// Only for a message the peer did not sign: a late or replayed genuine one says nothing.
    fn warn_invalid_handshake(&mut self, peer: &str) {
        if !self.invalid_handshake.allow(peer) {
            return;
        }
        self.listener.on_notice(&format!(
            "WARNING: invalid handshake from '{peer}'. Someone may be impersonating them. Nothing was sent. \
             Verify their safety number in person."
        ));
    }

    /// It is theirs, but signed for another time. The relay can also cause it, by playing back what is a day old.
    fn warn_other_time(&mut self, peer: &str) {
        let text = format!(
            "could not set up a secure session with {peer}: your two computers do not have the same time. Check the date, the time \
             and the time zone on both. If they are right, somebody played back an old message, which does no harm"
        );
        self.notice_some("other time", peer, &text);
    }

    async fn on_cipher(&mut self, peer: &str, counter: u64, ciphertext: &[u8]) {
        if self.current_key(peer).is_none() {
            self.notice_stranger(&format!("ignored a message from unknown user '{peer}'"));
            return;
        }
        let ad = associated_data(peer, &self.username);
        let decrypted = match self.links.get_mut(peer) {
            Some(link) => link.decrypt(counter, ciphertext, &ad),
            None => Err(()),
        };
        let Ok((current, expected, plaintext)) = decrypted else {
            return self.undecryptable(peer).await;
        };
        let Ok(body) = open_body(&plaintext) else {
            self.notice_some("malformed", peer, &format!("{peer} sent a malformed message"));
            return;
        };
        // Only authentic messages get here, so a jump in the counter means that
        // messages in between were lost or withheld by the relay, or that the
        // peer skipped them: it chooses its counters.
        let missing = counter - expected;
        if missing > 0 {
            let text = format!(
                "WARNING: {missing} message(s) from {peer} are missing: they were lost or held back on the way, or {peer} never sent them"
            );
            self.notice_some("missing", peer, &text);
        }
        if current {
            // The accounting of a replaced session was taken over at the switch.
            self.account(peer, &body, counter == 0);
            if self.is_queued(peer) && self.usable(peer) && !self.ready(peer) {
                let _ = self.renew(peer).await; // the peer is there, and may have been waited for
            }
        }
        let group = body.group.as_deref();
        let fate = body.file.as_ref().map(|part| self.inbox.as_mut().map_or(Fate::Ignored, |inbox| inbox.receive(peer, part, group)));
        if let Some(key) = self.keys.get(peer) {
            self.checks.received(peer, key, &body, fate, Instant::now());
        }
        match body.kind {
            Kind::Text => self.listener.on_message(peer, body.text.as_deref().unwrap_or_default(), group),
            Kind::File => {
                // The sender waits for room in its window: confirm parts as they
                // come (every other one, and the last), not after `ack_delay`.
                let last = body.file.as_ref().is_some_and(FilePart::last);
                let due = self.links.get_mut(peer).is_some_and(|link| {
                    link.files_unacked += 1;
                    current && (link.files_unacked >= FILE_ACK_EVERY || last)
                });
                if due {
                    self.ack_files(peer).await;
                }
            }
            Kind::Check => self.checks.told(peer, group.unwrap_or_default(), &body.checks, Instant::now()),
            Kind::Stop => self.on_stop(peer, body.id.unwrap_or_default()),
            Kind::Ack => {}
        }
        for transfer in self.inbox.as_mut().map(FileInbox::take_unwanted).unwrap_or_default() {
            let _ = self.transmit(peer, ChatBody::stop(transfer)).await; // the connection may be lost
        }
    }

    /// Check the delivery accounting of an authentic message.
    fn account(&mut self, peer: &str, body: &ChatBody, first: bool) {
        let ahead = self.options.confirm_timeout / FILE_AHEAD;
        let Some(link) = self.links.get_mut(peer) else { return };
        let mut started_over = 0;
        if first {
            // It tells whether the peer still has the replaced session.
            link.peer_continued = body.prev_sent.is_some();
            let carried = link.unconfirmed.iter().filter(|(counter, _)| counter.is_none()).count();
            if carried > 0 && !link.peer_continued {
                // E.g. the peer restarted: it cannot tell whether these arrived.
                link.unconfirmed.drain(..carried);
                started_over = carried;
            }
        }
        let mut lost = 0;
        let unchecked = link.prev_unchecked;
        if let (Some(sent), Some(received)) = (body.prev_sent, link.prev_received) {
            lost = sent.saturating_sub(received);
        }
        if let Some(acked) = body.acked {
            // Carried texts wait for a peer that could check them (see Link).
            let confirmed = link.unconfirmed.iter().take_while(|(counter, _)| match counter {
                Some(counter) => *counter <= acked,
                None => link.peer_continued,
            });
            let count = confirmed.count();
            let first = link.unconfirmed.drain(..count).next();
            if let Some((_, sent)) = first {
                link.pace(count, sent, ahead);
            }
        }
        // Acks and checks are not acked (no ping-pong), except an announcement that the
        // peer may be waiting on to confirm messages of the sessions before: even
        // one of 0, when the previous one was replaced before anything was sent in it.
        let owe = !body.is_automatic() || body.prev_sent.is_some();
        if started_over > 0 {
            self.watch_confirmations(peer);
            self.report_unconfirmed(peer, started_over, &format!("{peer} started over without the previous session"));
        }
        if lost > 0 {
            let more = if unchecked { ". Others from the session before that may be missing too" } else { "" };
            let text = format!(
                "WARNING: {lost} message(s) from {peer} in the previous session were never delivered: they were lost or held back on the way, or \
                 {peer} never sent them{more}"
            );
            self.notice_some("missing before", peer, &text);
        }
        if body.acked.is_some() {
            self.watch_confirmations(peer);
        }
        if owe {
            // The first ones after a renewal follow from it, not from what anyone does: no need to blur them.
            let blur = if first { Duration::ZERO } else { self.ack_blur() };
            self.owe_ack(peer, blur);
        }
    }

    fn on_undeliverable(&mut self, peer: &str) {
        if self.current_key(peer).is_none() {
            return; // nothing is sent to someone who is not a contact, so nothing bounced
        }
        // They will come back with fresh keys, so start over next time.
        let unconfirmed = self.links.get(peer).map_or(0, |link| link.unconfirmed.len());
        let renewing = self.links.get(peer).is_some_and(|link| link.renewed.is_some());
        let lost = self.peer_offline(peer, &format!("{peer} went offline"));
        if renewing && lost == 0 && unconfirmed == 0 {
            return; // they left some time ago, and Chatty only tried to renew the session: nothing that you did
        }
        let mut notice = format!("{peer} is not online");
        // The relay does not say which message bounced. A text of ours is always
        // queued or unconfirmed, so if neither holds one, only an automatic ack
        // or handshake bounced, and nothing the user wrote was lost.
        if lost > 0 || unconfirmed > 0 {
            notice.push_str("; message not delivered");
        }
        if lost > 1 {
            notice.push_str(&format!(" ({lost} queued message(s) dropped)"));
        }
        if unconfirmed > 0 {
            // The relay's word only: it may be hiding what it withheld.
            notice.push_str(". ");
            notice.push_str(&unconfirmed_text(peer, unconfirmed, "they seem to have gone offline"));
        }
        if lost > 0 || unconfirmed > 0 {
            self.listener.on_notice(&notice); // something you wrote: always said, and as rare as what you write
        } else {
            self.notice_some("offline", "", &notice);
        }
    }

    // --- timers ------------------------------------------------------------------

    /// Send an ack after `ack_delay` and `longer` unless another message carries it first.
    fn owe_ack(&mut self, peer: &str, longer: Duration) {
        let delay = self.options.ack_delay + longer;
        let Some(link) = self.links.get_mut(peer) else { return };
        link.ack_due = true;
        if !link.ack_timer {
            link.ack_timer = true;
            let id = link.id;
            self.schedule(delay, Timer::Ack { peer: peer.to_owned(), link: id });
        }
    }

    /// Up to three more ack delays, but never so long that a message would look withheld.
    fn ack_blur(&self) -> Duration {
        let longest = (4 * self.options.ack_delay).min(self.options.confirm_timeout / 6);
        let part = f64::from(u16::from_le_bytes(random_bytes())) / 65536.0;
        longest.saturating_sub(self.options.ack_delay).mul_f64(part)
    }

    async fn ack_timer_fired(&mut self, peer: &str, link_id: u64) {
        match self.links.get_mut(peer) {
            Some(link) if link.id == link_id => link.ack_timer = false,
            _ => return, // a replaced session's timer
        }
        self.send_ack(peer).await;
    }

    /// Send the ack the peer's link owes, if it still does.
    async fn send_ack(&mut self, peer: &str) {
        if self.links.get(peer).is_some_and(|link| link.ack_due) {
            let _ = self.transmit(peer, ChatBody::ack()).await; // the connection may be lost
        }
    }

    /// Confirm the file parts that arrived: now, or as soon as the pace allows.
    async fn ack_files(&mut self, peer: &str) {
        if self.file_acks.allow() {
            return self.send_ack(peer).await;
        }
        let Some(link) = self.links.get_mut(peer) else { return };
        if !link.file_ack_timer {
            link.file_ack_timer = true;
            let id = link.id;
            self.schedule(Duration::from_secs_f64(1.0 / self.options.file_ack_rate), Timer::FileAck { peer: peer.to_owned(), link: id });
        }
    }

    /// Wake up when the oldest unconfirmed message runs out of time.
    fn watch_confirmations(&mut self, peer: &str) {
        let timeout = self.options.confirm_timeout;
        let Some(link) = self.links.get_mut(peer) else { return };
        link.confirm_generation += 1; // any earlier timer is cancelled
        if let Some((_, sent)) = link.unconfirmed.front() {
            let delay = (*sent + timeout).saturating_duration_since(Instant::now());
            let timer = Timer::Confirm { peer: peer.to_owned(), link: link.id, generation: link.confirm_generation };
            self.schedule(delay, timer);
        }
    }

    async fn confirmation_overdue(&mut self, peer: &str, link_id: u64, generation: u64) {
        let count = match self.links.get_mut(peer) {
            // Acks are cumulative: if the oldest is not confirmed, none of the later ones are.
            Some(link) if link.id == link_id && link.confirm_generation == generation => {
                let count = link.unconfirmed.len();
                link.unconfirmed.clear(); // tell the user once
                link.window = FILE_ACK_EVERY; // they may still be on the way
                count
            }
            _ => return,
        };
        self.report_unconfirmed(peer, count, &format!("no acknowledgement for {} s", fmt_seconds(self.options.confirm_timeout)));
        // An ack only confirms messages with nothing missing before it, so after
        // a gap this session would never confirm anything again: re-key to start afresh.
        let current = self.current_key(peer).is_some() && self.links.get(peer).is_some_and(|link| link.id == link_id);
        if current {
            let _ = self.start_handshake(peer).await;
        }
    }

    fn report_unconfirmed(&self, peer: &str, count: usize, reason: &str) {
        self.listener.on_notice(&unconfirmed_text(peer, count, reason));
    }

    /// The connection ended by itself, so nothing more is sent or confirmed on
    /// it: say to whom the last messages may be lost. A relay could otherwise
    /// hold them back and hang up, and they would look sent.
    /// Each is said once.
    fn report_lost(&mut self) {
        let peers: BTreeSet<String> = self.links.keys().cloned().collect();
        for peer in &peers {
            let unconfirmed = self.links.get_mut(peer).map_or(0, |link| std::mem::take(&mut link.unconfirmed).len());
            if unconfirmed > 0 {
                self.report_unconfirmed(peer, unconfirmed, "the connection ended first");
            }
        }
        self.report_unsent("the connection ended first");
    }

    /// Say what still waits in the outbox, once.
    fn report_unsent(&mut self, reason: &str) {
        let unsent: BTreeMap<String, VecDeque<ChatBody>> = self.outbox.drain().filter(|(_, queued)| !queued.is_empty()).collect();
        for (peer, queued) in unsent {
            self.listener.on_notice(&format!("{} message(s) to {peer} not sent: {reason}", queued.len()));
        }
    }

    /// The peer has not answered our Init in time: say so, and let the next message retry.
    fn handshake_overdue(&mut self, peer: &str, id: u64) {
        if self.closing || self.pending.get(peer).is_none_or(|pending| pending.id != id) {
            return; // completed or abandoned
        }
        self.pending.remove(peer);
        let seconds = fmt_seconds(self.options.confirm_timeout);
        let queued = self.outbox.get(peer).map_or(0, VecDeque::len);
        if self.usable(peer) && queued > 0 {
            self.listener.on_notice(&format!(
                "{queued} message(s) to {peer} not sent yet: could not renew the session keys with {peer}, no answer for {seconds} s, \
                 and the old keys are not used any longer. {peer} may be offline, or something on the way blocks the renewal. \
                 Sending again retries."
            ));
        } else if self.usable(peer) {
            self.listener.on_notice(&format!(
                "WARNING: could not renew the session keys with {peer}: no answer for {seconds} s, so messages still use \
                 the old keys. {peer} may be offline, or something on the way blocks the renewal."
            ));
        } else if queued > 0 {
            self.listener.on_notice(&format!(
                "{queued} message(s) to {peer} not sent yet: no answer to the request for a secure session for {seconds} s. \
                 {peer} may not have added you as a contact, or something on the way blocks it. Sending again retries."
            ));
        }
    }

    /// The peer never confirmed the session we answered: forget it, and if
    /// messages wait for that peer, start a handshake of our own.
    async fn confirm_overdue(&mut self, peer: &str, id: u64) {
        if self.responding.get(peer).is_some_and(|responding| responding.id == id) {
            self.responding.remove(peer);
        }
        // Even if it was replaced by a newer one: a relay can play old ones back without end.
        if self.is_queued(peer) && !self.ready(peer) && !self.closing && self.current_key(peer).is_some() {
            let _ = self.start_handshake(peer).await;
        }
    }
}

fn far_future() -> Instant {
    Instant::now() + Duration::from_secs(86400 * 365)
}

/// What to say when a text reached the others in a group, but not `names`.
pub fn not_sent_to(names: &[String], error: &ClientError) -> String {
    format!("not sent to {}: {error}. The others in the group were sent it", names.join(", "))
}

fn unconfirmed_text(peer: &str, count: usize, reason: &str) -> String {
    format!("{count} message(s) to {peer} not confirmed delivered: {reason}. They may be lost, or held back on the way.")
}

fn offer_message(peer: &str, step: Step) -> Message {
    Message::Offer { peer: peer.to_owned(), step }
}

/// Binds each ciphertext to its sender and recipient, so the relay cannot
/// redirect a message to someone else unnoticed.
fn associated_data(sender: &str, recipient: &str) -> Vec<u8> {
    [MESSAGE_DOMAIN, b"\x00", sender.as_bytes(), b"\x00", recipient.as_bytes()].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A relay that floods the client gets ahead of it by a bounded number of
    /// messages: then the client stops reading, and the relay's writes stall.
    #[tokio::test]
    async fn a_flood_waits_in_the_connection_not_in_memory() {
        let (relay_end, client_end) = tokio::io::duplex(64 * 1024);
        let (incoming_tx, _incoming) = mpsc::channel(INCOMING_BACKLOG); // the actor is busy: nothing is taken
        tokio::spawn(read_loop(FrameReader::new(client_end, None), incoming_tx, Duration::from_secs(60)));
        let mut relay = FrameWriter::new(relay_end);
        let forged = Message::Cipher { peer: "alice".into(), counter: 1000, ciphertext: vec![0; 1000] };
        let mut sent = 0;
        while tokio::time::timeout(Duration::from_millis(200), relay.send(&forged)).await.is_ok() {
            sent += 1;
            assert!(sent < 10_000, "the client keeps reading");
        }
        // The backlog, the frame being read, and what fits in the connection's buffer.
        let frame = protocol::frame(&forged).unwrap().len();
        assert!(sent <= INCOMING_BACKLOG + 2 + 64 * 1024 / frame, "{sent} messages read ahead");
    }
}
