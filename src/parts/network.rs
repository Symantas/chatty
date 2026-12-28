// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The network part: SOCKS, TLS and your inbox, in a process that has none of your keys. And how the key
//! holder uses it ([`Network`]).

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

use super::channel::{self, Channel, Handed, Listens, Receiver, Sender};
use super::launcher::Launcher;
use super::wire::{FromNetwork, Id, NetworkAsks, NetworkGets, NotOpen, Notice, ToNetwork, Wire};
use super::Over;
use crate::client::{Connection, Contacts, LoginError, LoginFailure, Security, Target, Way};
use crate::crypto::{random_bytes, Proof, PublicIdentity, Signer, KEY_SIZE};
use crate::logging::{Level, Log};
use crate::mesh;
use crate::protocol::Login;
use crate::screen::BoxFuture;
use crate::server::{self, Listener, Owner, RelayConfig, RelayServer};
use crate::tor::{self, Link, Place, TorError};

/// Messages that wait until the network part takes them, at most: Chatty's own never lets so many wait.
const BACKLOG: usize = 1024;
/// Who can be at your inbox at once is far fewer (`server::Limits::max_connections`).
const MOST_ONLINE: usize = 1000;
/// Your inbox has this long to start,
const START_WITHIN: Duration = Duration::from_secs(15);
/// and this long to stop.
const STOP_WITHIN: Duration = Duration::from_secs(5);
/// Once one direction of a connection has ended, the other has this long to finish.
const LAST_WORDS: Duration = Duration::from_secs(5);
/// What is read of a connection at once.
const PIECE: usize = 64 * 1024;

/// More than all your friends' logins ask for, also when each comes back at once.
const SIGNATURES_PER_MINUTE: u32 = 2_000;
/// The inbox also asks again every few seconds about everyone who is there.
const MEMBERS_PER_MINUTE: u32 = 50_000;

const ENDED: &str = "the part of Chatty that speaks to the network has ended";
const SILENT: &str = "the part of Chatty that speaks to the network does nothing any more, as if another program had stopped it";
const LAUNCHER_SILENT: &str = "the part of Chatty that started it does nothing any more, as if another program had stopped it";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

// --- the key holder's side ----------------------------------------------------------------

/// The network part, as the key holder uses it.
pub struct Network {
    out: mpsc::Sender<(ToNetwork, Option<Handed>)>,
    heard: Arc<Heard>,
    over: Over,
    launcher: Arc<Launcher>,
    /// Where the launcher was told that Tor is.
    tor: Arc<tokio::sync::Mutex<Option<Place>>>,
    next: AtomicU32,
}

/// What it has said.
struct Heard {
    /// Those who wait for a connection.
    waiting: Mutex<HashMap<Id, oneshot::Sender<Result<[u8; 32], NotOpen>>>>,
    online: Mutex<HashSet<String>>,
    stopped: watch::Sender<bool>,
    /// How often it was asked for a sign of life since it last gave one.
    silent: AtomicU32,
}

/// Your inbox, as the network part is to run it, and what the key holder answers it with.
pub struct Inbox {
    /// Its onion address.
    pub host: String,
    pub username: String,
    /// In PEM.
    pub certificate: Vec<u8>,
    pub key: Zeroizing<Vec<u8>>,
    pub identity: Arc<Signer>,
    pub members: Arc<dyn Contacts>,
    pub log: Log,
}

impl Network {
    /// Have it run your inbox, with its onion service at `place` (None: at any port).
    /// When it or the launcher ends or stands still, the chat is `over`.
    pub async fn start(
        channel: Channel,
        launcher: Arc<Launcher>,
        inbox: Inbox,
        place: Option<Place>,
        over: Over,
    ) -> Result<mesh::Inbox, String> {
        let (from, mut to) = channel::split::<FromNetwork, ToNetwork>(channel).map_err(|e| e.to_string())?;
        let (out, mut waiting) = mpsc::channel::<(ToNetwork, Option<Handed>)>(BACKLOG);
        let cut_off = over.clone();
        tokio::spawn(async move {
            while let Some((message, handed)) = waiting.recv().await {
                if to.send(&message, handed).await.is_err() {
                    cut_off.because(ENDED);
                    return;
                }
            }
        });
        let start = ToNetwork::Start {
            host: inbox.host.clone(),
            username: inbox.username.clone(),
            owner: *inbox.identity.public().raw(),
            certificate: inbox.certificate.clone(),
            key: inbox.key.clone(),
        };
        let gone = |_| ENDED.to_owned();
        out.send((start, None)).await.map_err(gone)?;
        let (started, runs) = oneshot::channel();
        let (told, presence) = mpsc::unbounded_channel();
        let heard = Arc::new(Heard {
            waiting: Mutex::default(),
            online: Mutex::default(),
            stopped: watch::channel(false).0,
            silent: AtomicU32::new(0),
        });
        let answering = Answering {
            inbox,
            heard: heard.clone(),
            out: out.clone(),
            started: Some(started),
            told,
            signed: PerMinute::new(SIGNATURES_PER_MINUTE),
            asked: PerMinute::new(MEMBERS_PER_MINUTE),
        };
        let (silent, gone) = (over.clone(), over.clone());
        tokio::spawn(async move {
            let heard = answering.heard.clone();
            answering.listen(from).await;
            lock(&heard.waiting).clear();
            lock(&heard.online).clear();
            gone.because(ENDED);
        });
        let asked = launcher.clone();
        let place =
            tokio::task::spawn_blocking(move || asked.listen(place.unwrap_or(Place::here(0)))).await.map_err(|e| e.to_string())??;
        match tokio::time::timeout(START_WITHIN, runs).await {
            Ok(Ok(result)) => result?,
            Ok(Err(_)) => return Err(ENDED.into()),
            Err(_) => return Err("the part of Chatty that speaks to the network does not start your inbox".into()),
        }
        let (asks, answers) = (out.clone(), heard.clone());
        tokio::spawn(async move {
            // Counted, not timed: a computer that slept, or a Chatty that you stopped yourself, was not asked meanwhile.
            while answers.silent.fetch_add(1, Ordering::SeqCst) < channel::TRIES {
                let _ = asks.try_send((ToNetwork::Alive, None));
                tokio::time::sleep(channel::TRY).await;
            }
            silent.because(SILENT);
        });
        let asked = launcher.clone();
        over.watch("asks-launcher", LAUNCHER_SILENT, move || asked.is_alive())?;
        let network = Network { out, heard, over, launcher, tor: Arc::default(), next: AtomicU32::new(0) };
        Ok(mesh::Inbox::run_by(Arc::new(network), presence, place))
    }
}

/// Counts what is asked, and says when it is too much for a minute.
struct PerMinute {
    most: u32,
    since: Instant,
    asked: u32,
}

impl PerMinute {
    fn new(most: u32) -> PerMinute {
        PerMinute { most, since: Instant::now(), asked: 0 }
    }

    fn may(&mut self) -> bool {
        if self.since.elapsed() >= Duration::from_secs(60) {
            *self = PerMinute::new(self.most);
        }
        self.asked = self.asked.saturating_add(1);
        self.asked <= self.most
    }
}

/// What you are told, in the key holder's own words.
fn words(notice: Notice) -> String {
    match notice {
        Notice::NotReading => server::NOT_READING.into(),
        Notice::NotFromTor => server::NOT_FROM_TOR.into(),
        Notice::TooOften => server::TOO_OFTEN.into(),
        Notice::MoreRefused(many) => format!("{many}{}", server::MORE_REFUSED),
        Notice::Other => "something went wrong there".into(),
    }
}

/// Which of the notices a warning of the inbox is, for the key holder.
fn notice(warning: &str) -> Notice {
    match warning {
        server::NOT_READING => Notice::NotReading,
        server::NOT_FROM_TOR => Notice::NotFromTor,
        server::TOO_OFTEN => Notice::TooOften,
        _ => match warning.split_once(server::MORE_REFUSED).and_then(|(many, _)| many.parse().ok()) {
            Some(many) => Notice::MoreRefused(many),
            None => Notice::Other,
        },
    }
}

/// One that does not take what it is told in time has ended, as far as Chatty can tell.
fn cannot_reach(target: &Way, why: &str) -> LoginError {
    LoginError { message: format!("cannot reach {}:{}: {why}", target.host, target.port), kind: LoginFailure::Other }
}

impl mesh::Network for Network {
    fn dial(&self, target: &Target) -> BoxFuture<'static, Result<Connection, LoginError>> {
        let (way, proxy) = (target.way(), target.proxy.clone());
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (out, heard, launcher, tor) = (self.out.clone(), self.heard.clone(), self.launcher.clone(), self.tor.clone());
        Box::pin(async move {
            let failed = |why: &str| cannot_reach(&way, why);
            let Security::Pinned(pin) = way.security else { return Err(failed("its certificate is not known")) };
            {
                // (Another Tor takes the place of the last one when you appear online or offline.)
                let mut told = tor.lock().await;
                if *told != proxy {
                    let place = proxy.clone();
                    let telling = tokio::task::spawn_blocking(move || launcher.tor_is_at(place)).await;
                    telling.map_err(|e| failed(&e.to_string()))?.map_err(|e| failed(&e))?;
                    *told = proxy;
                }
            }
            let (ours, theirs) = channel::stream().map_err(|e| failed(&e.to_string()))?;
            let (answer, answered) = oneshot::channel();
            lock(&heard.waiting).insert(id, answer);
            let timeout_ms = u32::try_from(way.timeout.as_millis()).unwrap_or(u32::MAX);
            let ask = ToNetwork::Dial { id, host: way.host.clone(), port: way.port, pin, timeout_ms };
            if out.try_send((ask, Some(theirs))).is_err() {
                lock(&heard.waiting).remove(&id);
                return Err(failed(ENDED));
            }
            // (it has that long for each of two steps, Tor and TLS)
            let answered = tokio::time::timeout(way.timeout * 2 + LAST_WORDS, answered).await;
            let Ok(answered) = answered else {
                lock(&heard.waiting).remove(&id);
                return Err(failed("no answer"));
            };
            let binding = answered.map_err(|_| failed(ENDED))?.map_err(|why| match why {
                NotOpen::Refused => LoginError { kind: LoginFailure::ConnectionRefused, ..failed("the connection was refused") },
                NotOpen::PinMismatch => LoginError { kind: LoginFailure::PinMismatch, ..failed("it showed another certificate") },
                NotOpen::UnknownCertificate => {
                    LoginError { kind: LoginFailure::UnknownCertificate, ..failed("its certificate is not known") }
                }
                NotOpen::NotInvited => failed(tor::NOT_INVITED),
                NotOpen::Other => failed("no connection"),
            })?;
            Ok(Connection { stream: Box::new(ours), binding })
        })
    }

    fn home(&self, target: &Target) -> BoxFuture<'static, Result<Connection, LoginError>> {
        let (way, out) = (target.way(), self.out.clone());
        Box::pin(async move {
            let (ours, theirs) = channel::stream().map_err(|e| cannot_reach(&way, &e.to_string()))?;
            let binding = random_bytes();
            out.try_send((ToNetwork::Home { binding }, Some(theirs))).map_err(|_| cannot_reach(&way, ENDED))?;
            Ok(Connection { stream: Box::new(ours), binding })
        })
    }

    fn is_online(&self, name: &str) -> bool {
        lock(&self.heard.online).contains(name)
    }

    fn stop(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {
            let mut stopped = self.heard.stopped.subscribe();
            if self.out.try_send((ToNetwork::Stop, None)).is_ok() {
                let either = async {
                    tokio::select! {
                        _ = stopped.wait_for(|stopped| *stopped) => {}
                        _ = self.over.wait() => {}
                    }
                };
                let _ = tokio::time::timeout(STOP_WITHIN, either).await;
            }
        })
    }
}

/// Hears what the network part says, and answers what it may ask.
struct Answering {
    inbox: Inbox,
    heard: Arc<Heard>,
    out: mpsc::Sender<(ToNetwork, Option<Handed>)>,
    started: Option<oneshot::Sender<Result<(), String>>>,
    /// Who has arrived or left, for the mesh.
    told: mpsc::UnboundedSender<String>,
    signed: PerMinute,
    asked: PerMinute,
}

impl Answering {
    /// Until it ends, or says what no Chatty would: then nothing more is heard from it.
    async fn listen(mut self, mut from: Receiver<FromNetwork>) {
        // Your contacts are looked up in a file: apart, so that nothing else waits for it.
        let (look_up, mut asked) = mpsc::channel::<(Id, String, [u8; KEY_SIZE])>(BACKLOG);
        let (members, answers) = (self.inbox.members.clone(), self.out.clone());
        tokio::task::spawn_blocking(move || {
            while let Some((id, name, key)) = asked.blocking_recv() {
                // (the same answer for a name that you don't know and for another's key)
                let yes = PublicIdentity::from_raw(&key).is_ok_and(|key| members.knows(&name, &key));
                if answers.try_send((ToNetwork::Member { id, yes }, None)).is_err() {
                    return;
                }
            }
        });
        while let Ok(Some((message, _))) = from.receive().await {
            if self.hear(message, &look_up).is_none() {
                return;
            }
        }
    }

    fn hear(&mut self, message: FromNetwork, look_up: &mpsc::Sender<(Id, String, [u8; KEY_SIZE])>) -> Option<()> {
        match message {
            FromNetwork::Started => drop(self.started.take()?.send(Ok(()))),
            FromNetwork::Failed => {
                let why = "the part of Chatty that speaks to the network can't run your inbox";
                drop(self.started.take()?.send(Err(why.into())));
            }
            FromNetwork::Open { id, binding } => self.connected(id, Ok(binding)),
            FromNetwork::NotOpen { id, why } => self.connected(id, Err(why)),
            FromNetwork::Sign { id, binding, theirs, ours } => {
                let proof = if self.signed.may() { self.prove(&binding, &theirs, &ours) } else { None };
                self.out.try_send((ToNetwork::Signed { id, proof }, None)).ok()?;
            }
            FromNetwork::Member { id, name, key } => {
                if self.asked.may() {
                    look_up.try_send((id, name, key)).ok()?;
                } else {
                    self.out.try_send((ToNetwork::Member { id, yes: false }, None)).ok()?;
                }
            }
            FromNetwork::Presence { name, online } => {
                {
                    let mut now = lock(&self.heard.online);
                    if !online {
                        now.remove(&name);
                    } else if now.len() < MOST_ONLINE {
                        now.insert(name.clone());
                    } else {
                        return None;
                    }
                }
                self.told.send(name).ok()?;
            }
            FromNetwork::Notice(notice) => (self.inbox.log)(Level::Warning, &words(notice)),
            FromNetwork::Stopped => drop(self.heard.stopped.send_replace(true)),
            FromNetwork::Alive => self.heard.silent.store(0, Ordering::SeqCst),
        }
        Some(())
    }

    fn connected(&self, id: Id, result: Result<[u8; 32], NotOpen>) {
        let waiting = lock(&self.heard.waiting).remove(&id);
        if let Some(waiting) = waiting {
            let _ = waiting.send(result);
        }
    }

    /// All that it can have signed: that the inbox at your own address is yours. The address and whose it is
    /// are the key holder's own, and what is signed can't be taken for anything but that (`protocol::Login`).
    fn prove(&self, binding: &[u8; 32], theirs: &[u8; 32], ours: &[u8; 32]) -> Option<Proof> {
        let identity = &self.inbox.identity;
        let login = Login { owner: identity.public(), server: &self.inbox.host, binding, nonce: theirs };
        identity.sign(|by| login.owner_payload(ours, by)).ok()
    }
}

// --- the network part itself ----------------------------------------------------------------

/// Be the network part, until the key holder is gone. How it ended.
pub fn run(key_holder: Channel, launcher: Channel) -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let done = runtime.block_on(serve(key_holder, launcher));
    runtime.shutdown_background();
    done
}

/// What it asked, and waits to hear about.
#[derive(Default)]
struct Asked {
    proofs: Mutex<HashMap<Id, oneshot::Sender<Option<Proof>>>>,
    members: Mutex<HashMap<Id, oneshot::Sender<bool>>>,
    tor: Mutex<HashMap<Id, oneshot::Sender<Result<Handed, String>>>>,
}

struct Part {
    asked: Asked,
    to_key_holder: mpsc::UnboundedSender<FromNetwork>,
    to_launcher: mpsc::UnboundedSender<NetworkAsks>,
    next: AtomicU32,
    server: Mutex<Option<RelayServer>>,
}

/// Send what is put into the queue, in a task of its own.
fn sending<S: Wire + Send + Sync + 'static>(mut to: Sender<S>) -> mpsc::UnboundedSender<S> {
    let (queue, mut waiting) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(message) = waiting.recv().await {
            if to.send(&message, None).await.is_err() {
                return;
            }
        }
    });
    queue
}

async fn serve(key_holder: Channel, launcher: Channel) -> io::Result<()> {
    let (mut from_key_holder, to_key_holder) = channel::split::<ToNetwork, FromNetwork>(key_holder)?;
    let (mut from_launcher, to_launcher) = channel::split::<NetworkGets, NetworkAsks>(launcher)?;
    let part = Arc::new(Part {
        asked: Asked::default(),
        to_key_holder: sending(to_key_holder),
        to_launcher: sending(to_launcher),
        next: AtomicU32::new(0),
        server: Mutex::new(None),
    });
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            crate::integrity::still_looking();
        }
    });
    let (opened, mut listener) = (part.clone(), None);
    let (give_listener, listens) = oneshot::channel();
    let mut give_listener = Some(give_listener);
    tokio::spawn(async move {
        while let Ok(Some((message, handed))) = from_launcher.receive().await {
            match (message, handed) {
                (NetworkGets::Listener, Some(handed)) => drop(give_listener.take().map(|give| give.send(handed))),
                (NetworkGets::Tor { id }, Some(handed)) => opened.asked.got(id, |asked| &asked.tor, Ok(handed)),
                (NetworkGets::NoTor { id, why }, _) => opened.asked.got(id, |asked| &asked.tor, Err(why)),
                _ => return,
            }
        }
    });
    let mut listens = Some(listens);
    while let Some((message, handed)) = from_key_holder.receive().await? {
        match (message, handed) {
            (ToNetwork::Start { host, username, owner, certificate, key }, _) => {
                // (only the first has one to wait for)
                let Some(listens) = listens.take() else { return Err(io::ErrorKind::InvalidData.into()) };
                let start = part.clone().start(host, username, owner, certificate, key, listens);
                // In a task: what it asks the key holder is answered here.
                listener = Some(tokio::spawn(start));
            }
            (ToNetwork::Dial { id, host, port, pin, timeout_ms }, Some(stream)) => {
                let timeout = Duration::from_millis(timeout_ms.into());
                let way = Way { host, port, security: Security::Pinned(pin), timeout };
                tokio::spawn(part.clone().dial(id, way, stream));
            }
            (ToNetwork::Home { binding }, Some(stream)) => {
                if let Some(server) = &*lock(&part.server) {
                    server.let_in(stream.stream()?, binding);
                }
            }
            (ToNetwork::Signed { id, proof }, _) => part.asked.got(id, |asked| &asked.proofs, proof),
            (ToNetwork::Member { id, yes }, _) => part.asked.got(id, |asked| &asked.members, yes),
            (ToNetwork::Alive, _) => drop(part.to_key_holder.send(FromNetwork::Alive)),
            (ToNetwork::Stop, _) => {
                if let Some(starting) = listener.take() {
                    let _ = starting.await;
                }
                let server = lock(&part.server).take();
                if let Some(mut server) = server {
                    server.stop().await;
                }
                let _ = part.to_key_holder.send(FromNetwork::Stopped);
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
    Ok(())
}

impl Asked {
    /// Give the answer to whoever asked for it.
    fn got<T>(&self, id: Id, which: impl Fn(&Asked) -> &Mutex<HashMap<Id, oneshot::Sender<T>>>, answer: T) {
        let waiting = lock(which(self)).remove(&id);
        if let Some(waiting) = waiting {
            let _ = waiting.send(answer);
        }
    }
}

impl Part {
    fn id(&self) -> Id {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    /// Run the inbox, and say whether it does.
    async fn start(
        self: Arc<Self>,
        host: String,
        username: String,
        owner: [u8; 32],
        certificate: Vec<u8>,
        key: Zeroizing<Vec<u8>>,
        listens: oneshot::Receiver<Handed>,
    ) {
        let runs = async {
            let owner = PublicIdentity::from_raw(&owner).map_err(|e| e.to_string())?;
            let tls = crate::tls::server_config_of(&certificate, &key).map_err(|e| e.to_string())?;
            let (log, asks) = (self.to_key_holder.clone(), Arc::new(Asks { part: self.clone(), owner }));
            let log: Log = Arc::new(move |level, text: &str| {
                if level >= Level::Warning {
                    let _ = log.send(FromNetwork::Notice(notice(text)));
                }
            });
            let mut config = RelayConfig::new(&host, asks.clone(), Some(tls), log);
            config.members = Some(asks);
            config.owner = Some(username);
            let (told, mut presence) = mpsc::unbounded_channel::<String>();
            config.on_presence = Some(Arc::new(move |name: &str, _| drop(told.send(name.to_owned()))));
            let mut server = RelayServer::without_port(config).map_err(|e| e.to_string())?;
            let listener = listens.await.map_err(|_| "there is nothing to listen at".to_owned())?;
            let listener = match listener.listener().map_err(|e| e.to_string())? {
                #[cfg(windows)]
                Listens::Arriving(arriving) => Listener::Arriving(arriving),
                #[cfg(unix)]
                Listens::Port(listener) => Listener::Port(listener),
                #[cfg(unix)]
                Listens::Socket(listener) => Listener::Socket(listener, None), // (the launcher removes the file)
            };
            server.accept_from_tor_on(listener);
            *lock(&self.server) = Some(server);
            let part = self.clone();
            tokio::spawn(async move {
                // One after another, and as it is now: the last word on someone is the right one.
                while let Some(name) = presence.recv().await {
                    let online = lock(&part.server).as_ref().is_some_and(|server| server.is_online(&name));
                    let _ = part.to_key_holder.send(FromNetwork::Presence { name, online });
                }
            });
            Ok(())
        };
        let runs: Result<(), String> = runs.await;
        let _ = self.to_key_holder.send(match runs {
            Ok(()) => FromNetwork::Started,
            Err(_) => FromNetwork::Failed,
        });
    }

    /// Connect to a friend's inbox, and carry the connection over `stream` for as long as it lasts.
    async fn dial(self: Arc<Self>, id: Id, way: Way, stream: Handed) {
        let connected = async {
            tor::check_onion(&way.host).map_err(|why| LoginError { message: why, kind: LoginFailure::Other })?;
            let near = stream.stream().map_err(|e| LoginError { message: e.to_string(), kind: LoginFailure::Other })?;
            let far = way.through_tor(self.reach(&way.host, way.port)).await?;
            Ok::<_, LoginError>((near, far))
        };
        match connected.await {
            Ok((near, Connection { stream, binding })) => {
                let _ = self.to_key_holder.send(FromNetwork::Open { id, binding });
                carry(near, stream).await;
            }
            Err(e) => {
                let why = match e.kind {
                    LoginFailure::ConnectionRefused => NotOpen::Refused,
                    LoginFailure::PinMismatch => NotOpen::PinMismatch,
                    LoginFailure::UnknownCertificate => NotOpen::UnknownCertificate,
                    _ if e.message.contains(tor::NOT_INVITED) => NotOpen::NotInvited,
                    _ => NotOpen::Other,
                };
                let _ = self.to_key_holder.send(FromNetwork::NotOpen { id, why });
            }
        }
    }

    /// A connection through Tor to an onion service.
    async fn reach(&self, host: &str, port: u16) -> Result<Link, TorError> {
        let (id, (answer, answered)) = (self.id(), oneshot::channel());
        lock(&self.asked.tor).insert(id, answer);
        let unanswered = |_| TorError::Proxy("nothing opens a connection to it".into());
        self.to_launcher.send(NetworkAsks::Tor { id }).map_err(|_| TorError::Proxy(ENDED.into()))?;
        let stream = answered.await.map_err(unanswered)?.map_err(TorError::Proxy)?;
        let mut stream = stream.stream().map_err(|e| TorError::Proxy(e.to_string()))?;
        tor::go_through(&mut stream, host, port).await?;
        Ok(stream)
    }
}

/// Asks the key holder what only that knows.
struct Asks {
    part: Arc<Part>,
    owner: PublicIdentity,
}

impl Owner for Asks {
    fn public(&self) -> &PublicIdentity {
        &self.owner
    }

    fn prove<'a>(&'a self, login: Login<'a>, nonce: [u8; 32]) -> BoxFuture<'a, Option<Proof>> {
        Box::pin(async move {
            let (id, (answer, answered)) = (self.part.id(), oneshot::channel());
            lock(&self.part.asked.proofs).insert(id, answer);
            let ask = FromNetwork::Sign { id, binding: *login.binding, theirs: *login.nonce, ours: nonce };
            self.part.to_key_holder.send(ask).ok()?;
            answered.await.ok().flatten()
        })
    }
}

impl Contacts for Asks {
    /// The key holder tells nobody's key, only whether one is right.
    fn get(&self, _name: &str) -> Option<PublicIdentity> {
        None
    }

    /// (The server calls it where it may wait.)
    fn knows(&self, name: &str, key: &PublicIdentity) -> bool {
        if crate::protocol::check_username("name", name).is_err() {
            return false;
        }
        let (id, (answer, answered)) = (self.part.id(), oneshot::channel());
        lock(&self.part.asked.members).insert(id, answer);
        let ask = FromNetwork::Member { id, name: name.to_owned(), key: *key.raw() };
        self.part.to_key_holder.send(ask).is_ok() && answered.blocking_recv().unwrap_or(false)
    }
}

/// Carry what each end sends to the other, until both directions have ended (or one has, and the other does
/// not follow soon: an end that is gone can't say so apart from one that has only said all). On Windows, `near` is a
/// pipe, which can't say that only one direction is over: once the friend is gone, all of it ends.
async fn carry(near: impl AsyncRead + AsyncWrite, far: impl AsyncRead + AsyncWrite) {
    async fn one_way(mut from: impl AsyncRead + Unpin, mut to: impl AsyncWrite + Unpin) {
        let mut piece = Zeroizing::new(vec![0u8; PIECE]);
        while let Ok(length @ 1..) = from.read(&mut piece).await {
            if to.write_all(&piece[..length]).await.is_err() || to.flush().await.is_err() {
                return;
            }
        }
        let _ = to.shutdown().await;
    }
    let ((near_read, near_write), (far_read, far_write)) = (tokio::io::split(near), tokio::io::split(far));
    let mut out = std::pin::pin!(one_way(near_read, far_write));
    let mut back = std::pin::pin!(one_way(far_read, near_write));
    tokio::select! {
        () = &mut out => drop(tokio::time::timeout(LAST_WORDS, back).await),
        () = &mut back => if !cfg!(windows) { drop(tokio::time::timeout(LAST_WORDS, out).await) },
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;
    use crate::parts::launcher::{lanes, Pids, Serving};
    use crate::parts::wire::NetworkAsks;
    use crate::protocol::check_server_name;

    const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    /// The next message that is more than a question whether it is there.
    async fn next(hears: &mut Receiver<ToNetwork>) -> Option<(ToNetwork, Option<Handed>)> {
        loop {
            match hears.receive().await.unwrap() {
                Some((ToNetwork::Alive, _)) => {}
                other => return other,
            }
        }
    }

    /// The key holder's side, and the other end of its link, where a test is the network part: one that was broken into.
    async fn broken_into(identity: Arc<Signer>) -> (mesh::Inbox, Over, Receiver<ToNetwork>, Sender<FromNetwork>, PublicIdentity) {
        let (launcher, asks) = lanes().unwrap();
        let (gets, _network) = channel::pair().unwrap();
        Serving::start(launcher, gets, None, Pids::default()).unwrap();
        let (key_holder, ours) = channel::pair().unwrap();
        let (mut hears, mut says) = channel::split::<ToNetwork, FromNetwork>(ours).unwrap();
        let bob = *Signer::generate().public();
        let inbox = Inbox {
            host: HOST.into(),
            username: "alice".into(),
            certificate: vec![],
            key: Zeroizing::default(),
            identity,
            members: Arc::new(HashMap::from([("bob".to_owned(), bob)])),
            log: crate::logging::silent(),
        };
        let over = Over::default();
        let starting = tokio::spawn(Network::start(key_holder, Arc::new(Launcher::new(asks).unwrap()), inbox, None, over.clone()));
        assert!(matches!(hears.receive().await.unwrap().unwrap().0, ToNetwork::Start { .. }));
        says.send(&FromNetwork::Started, None).await.unwrap();
        let inbox = starting.await.unwrap().unwrap();
        (inbox, over, hears, says, bob)
    }

    #[tokio::test]
    async fn the_key_holder_signs_only_that_your_inbox_is_yours() {
        let identity = Arc::new(Signer::generate());
        let (_inbox, _ended, mut hears, mut says, bob) = broken_into(identity.clone()).await;
        let (binding, theirs, ours) = ([1; 32], [2; 32], [3; 32]);
        says.send(&FromNetwork::Sign { id: 9, binding, theirs, ours }, None).await.unwrap();
        let Some((ToNetwork::Signed { id: 9, proof: Some(proof) }, None)) = next(&mut hears).await else { panic!("no signature") };
        let owner = identity.public();
        let login = |server| Login { owner, server, binding: &binding, nonce: &theirs };
        let now = SystemTime::now();
        proof.check(owner, now, |by| login(HOST).owner_payload(&ours, by)).unwrap();
        // It is of no use to log in as Alice, nor for any other inbox.
        assert!(proof.check(owner, now, |by| login(HOST).visitor_payload(&ours, owner, "alice", by)).is_err());
        assert!(
            check_server_name("name", "other.onion").is_ok()
                && proof.check(owner, now, |by| login("other.onion").owner_payload(&ours, by)).is_err()
        );

        // Whom you know it is told only of those whose key it has: a wrong key and an unknown name are the same.
        for (id, name, key, right) in [(1, "bob", bob, true), (2, "bob", *owner, false), (3, "mallory", bob, false)] {
            says.send(&FromNetwork::Member { id, name: name.into(), key: *key.raw() }, None).await.unwrap();
            let Some((ToNetwork::Member { id: answered, yes }, None)) = next(&mut hears).await else { panic!("no answer") };
            assert_eq!((answered, yes), (id, right), "{name}");
        }
    }

    #[tokio::test]
    async fn the_key_holder_signs_no_more_than_friends_need() {
        let (_inbox, _ended, mut hears, mut says, _) = broken_into(Arc::new(Signer::generate())).await;
        let mut signed = 0;
        for id in 0..SIGNATURES_PER_MINUTE + 10 {
            says.send(&FromNetwork::Sign { id, binding: [1; 32], theirs: [2; 32], ours: [3; 32] }, None).await.unwrap();
            let Some((ToNetwork::Signed { proof, .. }, None)) = next(&mut hears).await else { panic!("no answer") };
            signed += u32::from(proof.is_some());
        }
        assert_eq!(signed, SIGNATURES_PER_MINUTE);
    }

    /// One that stands still ends the chat. It answers for a while, so that this is not only about the start.
    #[tokio::test]
    async fn a_network_part_that_stands_still_is_noticed() {
        let (_inbox, over, mut hears, mut says, _) = broken_into(Arc::new(Signer::generate())).await;
        for _ in 0..channel::TRIES + 2 {
            assert!(matches!(hears.receive().await.unwrap(), Some((ToNetwork::Alive, None))));
            says.send(&FromNetwork::Alive, None).await.unwrap();
            assert!(!over.is_over());
        }
        let stopped = Instant::now();
        assert_eq!(over.wait().await, SILENT);
        assert!(stopped.elapsed() <= channel::TRY * (channel::TRIES + 2), "{:?}", stopped.elapsed());
    }

    #[tokio::test]
    async fn a_network_part_that_says_what_no_chatty_does_is_heard_no_more() {
        for wrong in ["it starts twice", "a crowd at the inbox", "it hands something over"] {
            let (_inbox, over, _hears, mut says, _) = broken_into(Arc::new(Signer::generate())).await;
            match wrong {
                "it starts twice" => says.send(&FromNetwork::Started, None).await.unwrap(),
                "a crowd at the inbox" => {
                    for number in 0..=MOST_ONLINE {
                        let name = format!("visitor{number}");
                        if says.send(&FromNetwork::Presence { name, online: true }, None).await.is_err() {
                            break;
                        }
                    }
                }
                _ => {
                    // (what it wants opened is never taken as an answer to anything)
                    let (_kept, given) = channel::stream().unwrap();
                    says.send_as_it_is(&FromNetwork::Stopped.encode(), given).await.unwrap();
                }
            }
            let heard_no_more = tokio::time::timeout(Duration::from_secs(5), over.wait());
            assert!(heard_no_more.await.is_ok(), "{wrong}");
        }
    }

    #[tokio::test]
    async fn the_network_part_connects_to_onion_addresses_only_and_through_tor_only() {
        let (key_holder, to_part) = channel::pair().unwrap();
        let (launcher, asks) = channel::pair().unwrap();
        let running = std::thread::spawn(|| run(to_part, asks));
        let (mut hears, mut says) = channel::split::<FromNetwork, ToNetwork>(key_holder).unwrap();
        let (mut asked, mut gives) = channel::split::<NetworkAsks, NetworkGets>(launcher).unwrap();
        for (id, host) in [(1, "127.0.0.1"), (2, "example.org"), (3, HOST)] {
            let (_ours, theirs) = channel::stream().unwrap();
            let ask = ToNetwork::Dial { id, host: host.into(), port: 7878, pin: [0; 32], timeout_ms: 5000 };
            says.send(&ask, Some(theirs)).await.unwrap();
            if host == HOST {
                // This one goes on to ask for Tor, which is not there.
                let Some((NetworkAsks::Tor { id }, None)) = asked.receive().await.unwrap() else { panic!("it asks for nothing") };
                gives.send(&NetworkGets::NoTor { id, why: "no Tor today".into() }, None).await.unwrap();
            }
            let answer = hears.receive().await.unwrap().unwrap().0;
            assert_eq!(answer, FromNetwork::NotOpen { id, why: NotOpen::Other });
        }
        drop((hears, says));
        running.join().unwrap().unwrap(); // it ends with the key holder
    }
}
