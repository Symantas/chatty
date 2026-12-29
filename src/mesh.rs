// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Relay-free mode: friends link up through each other's inboxes, over Tor.
//!
//! Everyone runs an *inbox*: their own relay, on their own computer, reached
//! only as a Tor onion service, which carries messages only to and from its
//! owner (`RelayConfig::owner`). There is no relay in the middle that could see
//! who talks to whom: the only one who sees that Alice writes to Bob is Bob.
//!
//! A *link* to a friend is one ordinary Chatty connection, so the existing
//! [`Client`] runs on it unchanged (handshakes, ratchet, padding, acks, files):
//!
//! - you are logged in to your own inbox (over 127.0.0.1): that one client
//!   serves every friend who dialed you;
//! - for each friend whose inbox you dialed (through Tor), you have a client
//!   logged in there, which carries that friend's messages only.
//!
//! Who dials: whoever comes online dials each contact's inbox. Those online
//! answer, and you are linked; those offline dial you when they start. A dial
//! that fails is tried again for the first ten minutes only: Tor needs a while
//! to connect and to publish a new inbox (two friends who start together would
//! else both dial too early, and never meet), and a friend may need a call to
//! let you in. After that nobody polls. A link that drops is redialled, a few
//! times, by the side that dialed it. Your own login to your inbox is renewed
//! at once when it drops; only if that keeps failing does the chat end.
//!
//! You can also *appear offline* ([`Mesh::start_hidden`], [`Mesh::appear`]): your
//! inbox runs, but its onion service is not published, and nobody is dialed until
//! you write to them. They see you from then on, as over any link.
//!
//! Where a message to a friend goes:
//!
//! 1. through your own inbox, if they are there: they logged in to it with
//!    their key, so it is really them;
//! 2. else over the link you dialed to their inbox, if there is one;
//! 3. else through your own inbox anyway, which answers that they are offline.
//!
//! One link per pair: if two friends start at once, both dials succeed, and
//! each is at the other's inbox. Messages then flow either way (each side
//! writes through its own inbox), and the side with the *lower* identity key
//! closes the link it dialed (after a grace period, for acknowledgements still
//! on their way over it). Each side decides alone, from what it already knows
//! (both keys, and who is at its own inbox), so no message is needed to agree:
//! the link left is the one at the lower key's inbox.
//!
//! A link you dialed is never preferred over a friend at your own inbox: so
//! someone who forged a friend's inbox address in an invite gets your messages
//! to that friend only while the real one is not linked to you at all (and even
//! then nothing they can read, below).
//!
//! Why a forged inbox address gets nothing: every login and handshake signs the
//! relay's name, and a contact signs handshakes only for their own inbox, so
//! no session starts at someone else's (see the design report).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinSet};

use crate::chats::{new_id, Conversation};
use crate::client::{
    self, not_sent_to, Client, ClientError, Connection, Contacts, Listener, LoginError, LoginFailure, Options, Security, Target,
};
use crate::crypto::{PublicIdentity, Signer};
use crate::files::{FileInbox, FilePart, OutgoingFile};
use crate::group_check::GroupCheck;
use crate::keystore::{plausible_inboxes, Relay};
use crate::screen::BoxFuture;
use crate::server::{RelayConfig, RelayServer, StartError};
use crate::tor::{self, Place};

/// How long a message waits for your own login to your inbox to be renewed.
const RETURN_PATIENCE: Duration = Duration::from_secs(3);

/// Your contacts' inboxes, by contact name. May change while the mesh runs
/// (a contact added, removed, or with a new address).
pub trait Inboxes: Send + Sync {
    fn all(&self) -> BTreeMap<String, Relay>;
}

impl Inboxes for Mutex<BTreeMap<String, Relay>> {
    fn all(&self) -> BTreeMap<String, Relay> {
        self.lock().unwrap().clone()
    }
}

/// A file inbox for each new link (each keeps the parts its link brings).
pub type FileInboxes = Arc<dyn Fn() -> Option<FileInbox> + Send + Sync>;

#[derive(Clone, Debug)]
pub struct Timing {
    /// After you come online (or add a contact), a dial that fails is tried
    /// again after each of these in turn.
    pub first: Vec<Duration>,
    /// After a link you dialed drops, wait each of these in turn and dial
    /// again, until one succeeds or they run out (the friend will dial you
    /// when they are back).
    ///
    /// A link that drops before it `lasted` does not start this list afresh:
    /// each such drop in a row skips one more wait, and then nobody is dialed.
    /// Else someone who answers and hangs up would be dialed without end. The same
    /// goes for a friend who comes to your inbox, and leaves it before that.
    pub redial: Vec<Duration>,
    pub lasted: Duration,
    /// After your own login to your inbox drops, wait each of these in turn and
    /// log in again, until one succeeds. It is on this computer, so soon.
    /// Drops in a row count as in `redial`; when none is left, the chat ends.
    pub returns: Vec<Duration>,
    /// A link closed for the one-link-per-pair rule stays open this long, for
    /// acknowledgements still on their way over it.
    pub retire_after: Duration,
    /// How often links are checked against your contacts: a removed contact's
    /// link is closed, and a new contact (or a new address) is dialed.
    pub check_every: Duration,
    /// For one dial, through Tor.
    pub dial_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            first: [10, 20, 30, 60, 60, 120, 120, 180].map(Duration::from_secs).to_vec(),
            redial: vec![Duration::from_secs(5), Duration::from_secs(30), Duration::from_secs(120)],
            lasted: Duration::from_secs(60),
            returns: [0, 250, 1000, 3000, 10_000].map(Duration::from_millis).to_vec(),
            retire_after: Duration::from_secs(30),
            check_every: Duration::from_secs(5),
            dial_timeout: tor::CONNECT_TIMEOUT,
        }
    }
}

pub struct MeshConfig {
    pub username: String,
    pub identity: Arc<Signer>,
    /// Live: who may chat with you.
    pub contacts: Arc<dyn Contacts>,
    pub inboxes: Arc<dyn Inboxes>,
    /// Shared by every link: messages, notices and files from all friends.
    pub listener: Arc<dyn Listener>,
    pub files: FileInboxes,
    pub options: Options,
    pub timing: Timing,
    /// Your inbox, as friends know it: its onion name, port and certificate.
    pub own: Relay,
    /// Where Tor takes connections (SOCKS5), for dialing friends' inboxes.
    pub proxy: Place,
}

/// What connects you with others, and runs your inbox: in this process, or (on Linux) in one without your keys.
pub trait Network: Send + Sync {
    /// Connect to a friend's inbox.
    fn dial(&self, target: &Target) -> BoxFuture<'static, Result<Connection, LoginError>>;
    /// Connect to your own.
    fn home(&self, target: &Target) -> BoxFuture<'static, Result<Connection, LoginError>>;
    /// Whether someone is at your inbox now.
    fn is_online(&self, name: &str) -> bool;
    /// Stop your inbox.
    fn stop(&self) -> BoxFuture<'_, ()>;
}

/// All of it in this process.
struct Here {
    /// None once it was stopped.
    server: Mutex<Option<RelayServer>>,
    port: u16,
}

impl Network for Here {
    fn dial(&self, target: &Target) -> BoxFuture<'static, Result<Connection, LoginError>> {
        let target = target.clone();
        Box::pin(async move { client::open(&target).await })
    }

    fn home(&self, target: &Target) -> BoxFuture<'static, Result<Connection, LoginError>> {
        self.dial(&Target { host: "127.0.0.1".into(), port: self.port, ..target.clone() })
    }

    fn is_online(&self, name: &str) -> bool {
        self.server.lock().unwrap().as_ref().is_some_and(|server| server.is_online(name))
    }

    fn stop(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {
            let server = self.server.lock().unwrap().take();
            if let Some(mut server) = server {
                server.stop().await;
            }
        })
    }
}

/// Your inbox, running: a relay that carries messages only to and from you,
/// and tells the mesh who arrives and leaves.
pub struct Inbox {
    network: Arc<dyn Network>,
    presence: mpsc::UnboundedReceiver<String>,
    tor_place: Place,
}

impl Inbox {
    /// Start it on 127.0.0.1:`port` (0: any free port), for `owner`. Its onion
    /// service must point at [`Inbox::tor_place`], which takes connections from
    /// Tor only (each must start with Tor's PROXY header).
    pub async fn start(config: RelayConfig, owner: &str, port: u16) -> Result<Inbox, StartError> {
        Self::start_at(config, owner, port, None).await
    }

    /// As [`start`](Self::start), taking connections from Tor at `place`. None: at any port.
    pub async fn start_at(mut config: RelayConfig, owner: &str, port: u16, place: Option<Place>) -> Result<Inbox, StartError> {
        let (told, presence) = mpsc::unbounded_channel();
        config.owner = Some(owner.to_owned());
        config.on_presence = Some(Arc::new(move |name: &str, _| {
            let _ = told.send(name.to_owned());
        }));
        let mut server = RelayServer::start(config, "127.0.0.1", port).await?;
        match server.accept_from_tor(place).await {
            Ok(tor_place) => {
                let port = server.port();
                Ok(Inbox { network: Arc::new(Here { server: Mutex::new(Some(server)), port }), presence, tor_place })
            }
            Err(e) => {
                server.stop().await;
                Err(StartError::Io(e))
            }
        }
    }

    /// One that `network` runs, which has its onion service at `tor_place`. `presence` has the name of whoever
    /// arrives or leaves.
    pub fn run_by(network: Arc<dyn Network>, presence: mpsc::UnboundedReceiver<String>, tor_place: Place) -> Inbox {
        Inbox { network, presence, tor_place }
    }

    /// Stop it (when it is not handed to a [`Mesh`]).
    pub async fn stop(&mut self) {
        self.network.stop().await;
    }

    /// Where its onion service points.
    pub fn tor_place(&self) -> &Place {
        &self.tor_place
    }
}

/// Relay-free chat: your inbox, and a link to each friend online. Cloning
/// gives another handle to the same mesh.
#[derive(Clone)]
pub struct Mesh {
    inner: Arc<Inner>,
}

struct Inner {
    routes: Arc<Mutex<Routes>>,
    events: mpsc::UnboundedSender<Event>,
    listener: Arc<dyn Listener>,
    linked: watch::Receiver<BTreeSet<String>>,
    stopped: watch::Receiver<bool>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let _ = self.events.send(Event::Close(None));
    }
}

/// Who is where: read for every message sent.
struct Routes {
    /// Logged in to your own inbox.
    local: Client,
    /// Friends at your inbox now.
    present: HashSet<String>,
    /// The links you dialed, by friend.
    dialed: HashMap<String, Dialed>,
    /// You appear offline: nobody is dialed until you write to them.
    hidden: bool,
}

impl Routes {
    fn is_linked(&self, name: &str) -> bool {
        self.present.contains(name) || self.dialed.contains_key(name)
    }
}

struct Dialed {
    id: u64,
    client: Client,
    inbox: Relay,
    since: Instant,
}

enum Event {
    /// `waits`: how long to wait before each further try, if this one failed.
    Dialed {
        name: String,
        inbox: Relay,
        waits: Vec<Duration>,
        result: Result<Client, LoginError>,
    },
    Dropped {
        name: String,
        id: u64,
    },
    Redial {
        name: String,
        waits: Vec<Duration>,
    },
    /// Your own login to your inbox again; `waits` as above.
    Returned {
        waits: Vec<Duration>,
        result: Result<Client, LoginError>,
    },
    /// Appear online or offline from now on, dialing through this Tor if it is another one.
    Appear {
        online: bool,
        proxy: Option<Place>,
        done: oneshot::Sender<()>,
    },
    /// Your Tor started again.
    LookAgain,
    /// You write to a friend while you appear offline: dial them. `done` goes
    /// away once there is a link, or none can be made.
    Reach {
        name: String,
        done: oneshot::Sender<()>,
    },
    Close(Option<oneshot::Sender<()>>),
}

impl Mesh {
    /// Log in to your own inbox, then dial each contact's. Fails only if your
    /// own inbox does not take you (it then stops).
    pub async fn start(config: MeshConfig, inbox: Inbox) -> Result<Mesh, LoginError> {
        Self::start_as(config, inbox, false).await
    }

    /// As [`start`](Self::start), but you appear offline: nobody is dialed until
    /// you write to them. The inbox must not be published either: that is for
    /// whoever runs Tor (see [`tor::OnionService::unpublished`]).
    pub async fn start_hidden(config: MeshConfig, inbox: Inbox) -> Result<Mesh, LoginError> {
        Self::start_as(config, inbox, true).await
    }

    async fn start_as(config: MeshConfig, inbox: Inbox, hidden: bool) -> Result<Mesh, LoginError> {
        let Some(pin) = config.own.fingerprint else {
            inbox.network.stop().await;
            return Err(LoginError { message: "your inbox has no certificate".into(), kind: LoginFailure::Other });
        };
        let checks = Arc::new(GroupCheck::new(config.contacts.clone(), config.listener.clone(), config.options.check_grace));
        let local = log_in_at_home(&config, &*inbox.network, pin, checks.clone()).await;
        let local = match local {
            Ok(local) => local,
            Err(e) => {
                inbox.network.stop().await;
                return Err(e);
            }
        };
        let (events, receiver) = mpsc::unbounded_channel();
        let (linked_tx, linked) = watch::channel(BTreeSet::new());
        let (stopped_tx, stopped) = watch::channel(false);
        let routes = Arc::new(Mutex::new(Routes { local, present: HashSet::new(), dialed: HashMap::new(), hidden }));
        let listener = config.listener.clone();
        let coordinator = Coordinator {
            config,
            network: inbox.network,
            pin,
            checks,
            returning: None,
            returned: Instant::now(),
            short_returns: 0,
            routes: routes.clone(),
            events: events.clone(),
            dialing: HashSet::new(),
            wanted: HashMap::new(),
            tried: HashMap::new(),
            told: HashSet::new(),
            short_links: HashMap::new(),
            came: HashMap::new(),
            retiring: Vec::new(),
            retire_timers: JoinSet::new(),
            next_id: 0,
            linked: linked_tx,
        };
        tokio::spawn(async move {
            coordinator.run(inbox.presence, receiver).await;
            let _ = stopped_tx.send(true);
        });
        Ok(Mesh { inner: Arc::new(Inner { routes, events, listener, linked, stopped }) })
    }

    /// The friends you are linked with now: you can write to them.
    pub fn linked(&self) -> BTreeSet<String> {
        self.inner.linked.borrow().clone()
    }

    /// Changes whenever someone is linked or unlinked.
    pub fn watch_linked(&self) -> watch::Receiver<BTreeSet<String>> {
        self.inner.linked.clone()
    }

    /// The friends you dialed and have a link to (the others you are linked
    /// with dialed you).
    pub fn dialed(&self) -> BTreeSet<String> {
        self.inner.routes.lock().unwrap().dialed.keys().cloned().collect()
    }

    /// Whether you appear offline.
    pub fn is_hidden(&self) -> bool {
        self.inner.routes.lock().unwrap().hidden
    }

    /// Appear online (each friend is dialed, as at the start) or offline (every
    /// link you dialed is closed, and nobody is dialed until you write to them),
    /// reaching others through the Tor at `proxy` from now on, if given.
    ///
    /// The links that friends made to your inbox end with the Tor that published it.
    pub async fn appear(&self, online: bool, proxy: Option<Place>) {
        let (done, wait) = oneshot::channel();
        if self.inner.events.send(Event::Appear { online, proxy, done }).is_ok() {
            let _ = wait.await;
        }
    }

    /// Dial each friend who has no link, as at the start: your Tor started again, and every link through it is gone.
    ///
    /// Friends dial you too, but theirs may still know your inbox as your last Tor published it, and
    /// wait for an answer from there. Yours knows nothing old. (While you appear offline, nobody is dialed.)
    pub fn look_again(&self) {
        let _ = self.inner.events.send(Event::LookAgain);
    }

    /// Who in `conversation` is dialed first when you write there, as you appear offline.
    pub fn to_dial(&self, conversation: &Conversation) -> Vec<String> {
        let routes = self.inner.routes.lock().unwrap();
        if !routes.hidden {
            return vec![];
        }
        conversation.recipients().into_iter().filter(|name| !routes.is_linked(name)).collect()
    }

    /// Dial those, all at once, and wait until each has a link or cannot be reached.
    pub async fn reach(&self, conversation: &Conversation) {
        let mut waiting = Vec::new();
        for name in self.to_dial(conversation) {
            let (done, wait) = oneshot::channel();
            let _ = self.inner.events.send(Event::Reach { name, done });
            waiting.push(wait);
        }
        for wait in waiting {
            let _ = wait.await; // always an error: `done` is only ever dropped
        }
    }

    /// Where a message to `name` goes (see the module's documentation). The
    /// number tells routes apart (0: your inbox).
    fn route(&self, name: &str) -> (u64, Client) {
        let routes = self.inner.routes.lock().unwrap();
        match routes.dialed.get(name) {
            Some(dialed) if !routes.present.contains(name) => (dialed.id, dialed.client.clone()),
            _ => (0, routes.local.clone()),
        }
    }

    /// The conversation split by route: each part goes over one link.
    fn split(&self, conversation: &Conversation) -> Vec<(Client, Conversation)> {
        match conversation {
            Conversation::Direct(name) => vec![(self.route(name).1, conversation.clone())],
            Conversation::Group { name, .. } => {
                let mut parts: BTreeMap<u64, (Client, Vec<String>)> = BTreeMap::new();
                for member in conversation.recipients() {
                    let (id, client) = self.route(&member);
                    parts.entry(id).or_insert_with(|| (client, Vec::new())).1.push(member);
                }
                parts.into_values().map(|(client, members)| (client, Conversation::Group { name: name.clone(), members })).collect()
            }
        }
    }

    /// Wait, but not for long, while your own login to your inbox is being
    /// renewed: what is sent there until then would fail.
    async fn at_home(&self) {
        let deadline = Instant::now() + RETURN_PATIENCE;
        let away = || self.inner.routes.lock().unwrap().local.is_closed() && !self.is_closed();
        while away() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Send a text: one encrypted copy per recipient, each over its link. An
    /// error means nobody was sent it; who alone was not is said in a notice.
    pub async fn send(&self, conversation: &Conversation, text: &str) -> Result<(), ClientError> {
        self.at_home().await;
        self.reach(conversation).await;
        self.send_now(conversation, text).await
    }

    /// As [`send`](Self::send), but nobody is dialed for it.
    pub async fn send_now(&self, conversation: &Conversation, text: &str) -> Result<(), ClientError> {
        self.at_home().await;
        let (mut failed, mut sent) = (Vec::new(), false);
        let id = new_id(); // one, whatever way each copy goes
        for (client, part) in self.split(conversation) {
            match client.send_as(&part, text, id).await {
                Ok(()) => sent = true,
                Err(e) => failed.push((part.recipients(), e)),
            }
        }
        if !sent {
            return joined(failed.into_iter().map(|(_, e)| e.0).collect());
        }
        for (names, error) in failed {
            self.inner.listener.on_notice(&not_sent_to(&names, &error));
        }
        Ok(())
    }

    /// Send a file to everyone in the conversation, over each one's link at
    /// once. `progress` follows the first link's.
    pub async fn send_file(
        &self,
        conversation: &Conversation,
        file: &OutgoingFile,
        progress: Box<dyn FnMut(&FilePart) + Send>,
    ) -> Result<(), ClientError> {
        self.at_home().await;
        self.reach(conversation).await;
        let mut sending = JoinSet::new();
        let id = new_id();
        let mut progress = Some(progress);
        for (client, part) in self.split(conversation) {
            let parts = file.parts().map_err(|e| ClientError(e.0))?;
            let mut shown = progress.take().unwrap_or_else(|| Box::new(|_: &FilePart| {}));
            sending.spawn(async move { client.send_file_as(&part, parts, id, |p| shown(p)).await });
        }
        let mut failed = Vec::new();
        while let Some(result) = sending.join_next().await {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(e)) => failed.push(e.0),
                Err(e) => failed.push(e.to_string()),
            }
        }
        joined(failed)
    }

    /// Wait until the mesh has stopped: closed, or your own inbox went away.
    pub async fn closed(&self) {
        let mut stopped = self.inner.stopped.clone();
        let _ = stopped.wait_for(|done| *done).await;
    }

    pub fn is_closed(&self) -> bool {
        *self.inner.stopped.borrow()
    }

    /// Close every link (confirming what arrived), then your inbox.
    pub async fn close(&self) {
        let (done, wait) = oneshot::channel();
        if self.inner.events.send(Event::Close(Some(done))).is_ok() {
            let _ = wait.await;
        }
        self.closed().await;
    }
}

impl fmt::Debug for Mesh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mesh").field("linked", &self.linked()).finish()
    }
}

fn joined(failed: Vec<String>) -> Result<(), ClientError> {
    if failed.is_empty() {
        Ok(())
    } else {
        Err(ClientError(failed.join("; ")))
    }
}

/// Your own login to your inbox.
fn log_in_at_home(
    config: &MeshConfig,
    network: &dyn Network,
    pin: [u8; 32],
    checks: Arc<GroupCheck>,
) -> impl Future<Output = Result<Client, LoginError>> + Send + 'static {
    let target = Target::new(&config.own.host, config.own.port, Security::Pinned(pin), *config.identity.public());
    let (username, identity, contacts) = (config.username.clone(), config.identity.clone(), config.contacts.clone());
    let (listener, files, options) = (config.listener.clone(), (config.files)(), config.options);
    let connecting = network.home(&target);
    async move { Client::connect_over(connecting.await?, &username, identity, contacts, listener, files, options, &target, checks).await }
}

/// How often to look whether you typed your passphrase again (see [`Signer`]).
const LOOK_FOR_KEY: Duration = Duration::from_millis(500);

/// A link to a friend's inbox carries that friend only.
struct Only {
    contacts: Arc<dyn Contacts>,
    name: String,
}

impl Contacts for Only {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        if name == self.name {
            self.contacts.get(name)
        } else {
            None
        }
    }
}

/// Owns everything that changes: one event at a time.
struct Coordinator {
    config: MeshConfig,
    network: Arc<dyn Network>,
    /// Your inbox's certificate.
    pin: [u8; 32],
    /// What arrived in groups, over any link.
    checks: Arc<GroupCheck>,
    /// Your own login to your inbox has dropped, and is being renewed.
    returning: Option<AbortHandle>,
    /// When you last logged in there, and how many such logins in a row dropped soon.
    returned: Instant,
    short_returns: usize,
    routes: Arc<Mutex<Routes>>,
    events: mpsc::UnboundedSender<Event>,
    dialing: HashSet<String>,
    /// Friends you write to while you appear offline: those messages wait for the dial.
    wanted: HashMap<String, Vec<oneshot::Sender<()>>>,
    /// The address last dialed for each friend: a new one starts the dialing
    /// (see [`Timing::first`]), then only a link that drops does.
    tried: HashMap<String, Relay>,
    /// Friends whose inbox turned you away, told once.
    told: HashSet<String>,
    /// How many links in a row dropped soon (see [`Timing::redial`]), by friend.
    short_links: HashMap<String, usize>,
    /// Since when each friend is at your own inbox.
    came: HashMap<String, Instant>,
    /// Links closing after their grace period, and the timers that close them.
    retiring: Vec<Client>,
    retire_timers: JoinSet<()>,
    next_id: u64,
    linked: watch::Sender<BTreeSet<String>>,
}

impl Coordinator {
    async fn run(mut self, mut presence: mpsc::UnboundedReceiver<String>, mut events: mpsc::UnboundedReceiver<Event>) {
        let mut checking = tokio::time::interval(self.config.timing.check_every);
        checking.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let local = self.routes.lock().unwrap().local.clone();
            tokio::select! {
                Some(name) = presence.recv() => self.on_presence(&name),
                Some(event) = events.recv() => match event {
                    Event::Dialed { name, inbox, waits, result } => self.on_dialed(name, inbox, waits, result),
                    Event::Dropped { name, id } => self.on_dropped(&name, id),
                    Event::Redial { name, waits } => self.on_redial(name, waits),
                    Event::Returned { waits, result } => match result {
                        Ok(client) => self.on_returned(client),
                        Err(_) => {
                            if !self.schedule_return(waits) {
                                return self.end(&mut events).await;
                            }
                        }
                    },
                    Event::Appear { online, proxy, done } => {
                        self.on_appear(online, proxy);
                        let _ = done.send(());
                    }
                    Event::LookAgain => self.tried.clear(), // everyone is dialed afresh, at the next check
                    Event::Reach { name, done } => self.on_reach(name, done),
                    Event::Close(done) => {
                        self.shutdown(&mut events).await;
                        if let Some(done) = done {
                            let _ = done.send(());
                        }
                        return;
                    }
                },
                _ = checking.tick() => self.check(),
                _ = local.closed(), if self.returning.is_none() => {
                    let waits = self.waits_to_return();
                    if !self.schedule_return(waits) {
                        return self.end(&mut events).await;
                    }
                }
            }
            self.publish_linked();
        }
    }

    /// Your inbox does not take you back.
    async fn end(&mut self, events: &mut mpsc::UnboundedReceiver<Event>) {
        self.config.listener.on_notice("your inbox stopped: the chat has ended");
        self.shutdown(events).await;
    }

    fn waits_to_return(&mut self) -> Vec<Duration> {
        if self.returned.elapsed() >= self.config.timing.lasted {
            self.short_returns = 0;
        }
        let waits = self.config.timing.returns.iter().skip(self.short_returns).copied().collect();
        self.short_returns += 1;
        waits
    }

    /// Log in to your own inbox again after the first of `waits`; the rest are
    /// for if that fails too. False: none is left.
    fn schedule_return(&mut self, mut waits: Vec<Duration>) -> bool {
        if waits.is_empty() {
            return false;
        }
        let wait = waits.remove(0);
        let login = log_in_at_home(&self.config, &*self.network, self.pin, self.checks.clone());
        let (events, identity) = (self.events.clone(), self.config.identity.clone());
        let renewing = tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            // Without a helper key that counts there is no login: not a try that failed, but one that waits for your passphrase.
            while !identity.counts(identity.now()) {
                tokio::time::sleep(LOOK_FOR_KEY).await;
            }
            let result = login.await;
            let _ = events.send(Event::Returned { waits, result });
        });
        self.returning = Some(renewing.abort_handle());
        true
    }

    fn on_returned(&mut self, client: Client) {
        self.returning = None;
        self.returned = Instant::now();
        let present: Vec<String> = {
            let mut routes = self.routes.lock().unwrap();
            routes.local = client.clone();
            routes.present.iter().cloned().collect()
        };
        self.config.listener.on_notice("connected to your inbox again: the chat goes on");
        // The sessions ended with the old login, but the friends there still use
        // theirs, and what they write next could not be read: new ones now.
        tokio::spawn(async move {
            for name in present {
                let _ = client.start_session(&name).await; // gone, or no longer a contact
            }
        });
    }

    /// Your contacts' inboxes that can be theirs. The store refuses the others,
    /// but one dialed here would put out your own login, so it is made sure of.
    fn inboxes(&self) -> BTreeMap<String, Relay> {
        plausible_inboxes(self.config.inboxes.all(), Some(&self.config.own)).0
    }

    fn me_lower_than(&self, name: &str) -> Option<bool> {
        let theirs = self.config.contacts.get(name)?;
        Some(self.config.identity.public().raw() < theirs.raw())
    }

    fn is_present(&self, name: &str) -> bool {
        self.routes.lock().unwrap().present.contains(name)
    }

    fn is_linked(&self, name: &str) -> bool {
        self.routes.lock().unwrap().is_linked(name)
    }

    fn is_hidden(&self) -> bool {
        self.routes.lock().unwrap().hidden
    }

    fn on_appear(&mut self, online: bool, proxy: Option<Place>) {
        if let Some(proxy) = proxy {
            self.config.proxy = proxy;
        }
        self.wanted.clear();
        self.tried.clear(); // online: everyone is dialed afresh, at the next check
        let dialed = {
            let mut routes = self.routes.lock().unwrap();
            routes.hidden = !online;
            if online {
                HashMap::new()
            } else {
                std::mem::take(&mut routes.dialed)
            }
        };
        for link in dialed.into_values() {
            self.retire(link.client, Duration::ZERO);
        }
        if !online {
            // Nor does one stay that was to be closed later: whoever has it would still see you.
            self.retire_timers.abort_all();
            for client in std::mem::take(&mut self.retiring) {
                self.retire(client, Duration::ZERO);
            }
        }
    }

    fn on_reach(&mut self, name: String, done: oneshot::Sender<()>) {
        if self.is_linked(&name) {
            return;
        }
        if !self.dialing.contains(&name) {
            let inbox = self.inboxes().remove(&name).filter(|_| self.config.contacts.get(&name).is_some());
            let Some(inbox) = inbox else { return };
            self.dial(name.clone(), inbox, vec![]);
        }
        if self.dialing.contains(&name) {
            self.wanted.entry(name).or_default().push(done);
        }
    }

    fn on_presence(&mut self, name: &str) {
        if name == self.config.username {
            return;
        }
        // The relay's word is a hint (a reconnect can report out of order): ask it.
        if self.network.is_online(name) {
            self.routes.lock().unwrap().present.insert(name.to_owned());
            self.came.entry(name.to_owned()).or_insert_with(Instant::now);
            self.settle(name);
        } else {
            // They came by themselves, and stayed: as good as a link that lasted.
            if self.came.remove(name).is_some_and(|came| came.elapsed() >= self.config.timing.lasted) {
                self.short_links.remove(name);
            }
            self.routes.lock().unwrap().present.remove(name);
        }
    }

    /// One link per pair: with both, the lower key closes the one it dialed.
    fn settle(&mut self, name: &str) {
        if !self.is_present(name) || self.me_lower_than(name) != Some(true) {
            return;
        }
        let dialed = self.routes.lock().unwrap().dialed.remove(name);
        if let Some(dialed) = dialed {
            self.retire(dialed.client, self.config.timing.retire_after);
        }
    }

    /// Close a link that Chatty, not you, has no more use for: you are told of
    /// messages it leaves unconfirmed.
    fn retire(&mut self, client: Client, after: Duration) {
        self.retiring.push(client.clone());
        self.retire_timers.spawn(async move {
            tokio::time::sleep(after).await;
            client.close_and_report().await;
        });
    }

    /// Close links to removed contacts (or old addresses); dial new ones.
    fn check(&mut self) {
        while self.retire_timers.try_join_next().is_some() {}
        self.retiring.retain(|client| !client.is_closed());
        let inboxes = self.inboxes();
        // Someone who is not in your list now is dialed again once they are back in it.
        self.tried.retain(|name, inbox| inboxes.get(name) == Some(inbox) && self.config.contacts.get(name).is_some());
        self.short_links.retain(|name, _| self.tried.contains_key(name));
        let stale: Vec<String> = {
            let routes = self.routes.lock().unwrap();
            routes
                .dialed
                .iter()
                .filter(|(name, dialed)| self.config.contacts.get(name).is_none() || inboxes.get(*name) != Some(&dialed.inbox))
                .map(|(name, _)| name.clone())
                .collect()
        };
        for name in stale {
            let dialed = self.routes.lock().unwrap().dialed.remove(&name);
            if let Some(dialed) = dialed {
                self.retire(dialed.client, Duration::ZERO);
            }
        }
        if self.is_hidden() {
            return;
        }
        for (name, inbox) in inboxes {
            let new_address = self.tried.get(&name) != Some(&inbox);
            if new_address && self.config.contacts.get(&name).is_some() && !self.is_linked(&name) && !self.dialing.contains(&name) {
                self.dial(name, inbox, self.config.timing.first.clone());
            }
        }
    }

    fn dial(&mut self, name: String, inbox: Relay, waits: Vec<Duration>) {
        let Some(pin) = inbox.fingerprint else { return };
        let Some(owner) = self.config.contacts.get(&name) else { return }; // removed just now
        self.dialing.insert(name.clone());
        self.tried.insert(name.clone(), inbox.clone());
        let mut target = Target::new(&inbox.host, inbox.port, Security::Pinned(pin), owner);
        target.proxy = Some(self.config.proxy.clone());
        target.timeout = self.config.timing.dial_timeout;
        let config = &self.config;
        let (username, identity, listener, options) =
            (config.username.clone(), config.identity.clone(), config.listener.clone(), config.options);
        let contacts: Arc<dyn Contacts> = Arc::new(Only { contacts: config.contacts.clone(), name: name.clone() });
        let files = (config.files)();
        let (events, checks) = (self.events.clone(), self.checks.clone());
        let connecting = self.network.dial(&target);
        tokio::spawn(async move {
            let result = match connecting.await {
                Ok(connection) => {
                    Client::connect_over(connection, &username, identity, contacts, listener, files, options, &target, checks).await
                }
                Err(e) => Err(e),
            };
            let _ = events.send(Event::Dialed { name, inbox, waits, result });
        });
    }

    fn on_dialed(&mut self, name: String, inbox: Relay, waits: Vec<Duration>, result: Result<Client, LoginError>) {
        self.dialing.remove(&name);
        // (whoever waits for this dial goes on when this is dropped: at the end, with the link in place)
        let waiting = self.wanted.remove(&name);
        if waiting.is_none() && self.is_hidden() {
            // Dialed before you went offline.
            if let Ok(client) = result {
                self.retire(client, Duration::ZERO);
            }
            return;
        }
        let client = match result {
            Ok(client) => client,
            Err(error) => {
                self.dial_failed(&name, &error);
                if !self.is_linked(&name) {
                    self.schedule_redial(name, waits);
                }
                return;
            }
        };
        let current = self.inboxes().get(&name) == Some(&inbox) && self.config.contacts.get(&name).is_some();
        if !current {
            self.tried.remove(&name);
        }
        if !current || self.routes.lock().unwrap().dialed.contains_key(&name) {
            self.retire(client, Duration::ZERO);
            return;
        }
        self.told.remove(&name);
        self.next_id += 1;
        let id = self.next_id;
        self.routes.lock().unwrap().dialed.insert(name.clone(), Dialed { id, client: client.clone(), inbox, since: Instant::now() });
        let events = self.events.clone();
        let watched = name.clone();
        tokio::spawn(async move {
            client.closed().await;
            let _ = events.send(Event::Dropped { name: watched, id });
        });
        self.settle(&name);
    }

    /// Say why, once, when it is something you can do something about.
    fn dial_failed(&mut self, name: &str, error: &LoginError) {
        let text = match error.kind {
            _ if error.message.contains(crate::tor::NOT_INVITED) => format!(
                "{name} does not let you find their address: they have not added your newest invite code yet, or removed you. \
                 Send them your code"
            ),
            LoginFailure::NotMember => {
                format!("{name}'s inbox did not let you in: they have not added you yet (send them your invite code)")
            }
            LoginFailure::PinMismatch => format!(
                "{name}'s inbox showed another certificate than the one in their invite code: nothing was sent there. Ask {name} \
                 for their invite code again"
            ),
            LoginFailure::NotTheirs => format!(
                "WARNING: what answers at {name}'s address did not prove that it is {name}'s inbox. It was not told who you are. \
                 Ask {name} for their invite code again, and compare how your addresses start and end"
            ),
            LoginFailure::OtherVersion => format!(
                "{name}'s inbox hung up, or runs another version of Chatty. If one of you has not upgraded yet, you can't chat with \
                 each other: everyone has to upgrade"
            ),
            LoginFailure::Clock => format!(
                "could not connect to {name}: your two computers do not have the same time. Check the date, the time and the time \
                 zone on both"
            ),
            _ => return, // offline, most likely: they dial you when they start
        };
        if self.told.insert(name.to_owned()) {
            self.config.listener.on_notice(&text);
        }
    }

    fn on_dropped(&mut self, name: &str, id: u64) {
        let dropped = {
            let mut routes = self.routes.lock().unwrap();
            let ours = routes.dialed.get(name).is_some_and(|dialed| dialed.id == id);
            ours.then(|| routes.dialed.remove(name)).flatten()
        };
        let Some(dropped) = dropped else { return }; // closed on purpose: it was taken out first
        let short = self.short_links.entry(name.to_owned()).or_default();
        if dropped.since.elapsed() >= self.config.timing.lasted {
            *short = 0;
        }
        let waits = self.config.timing.redial.iter().skip(*short).copied().collect();
        *short += 1;
        if !self.is_linked(name) {
            self.schedule_redial(name.to_owned(), waits);
        }
    }

    /// Dial again after the first of `waits`; the rest are for if that fails too.
    /// Not while you appear offline: your next message to them does.
    fn schedule_redial(&mut self, name: String, mut waits: Vec<Duration>) {
        if waits.is_empty() || self.is_hidden() {
            return;
        }
        let wait = waits.remove(0);
        let events = self.events.clone();
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            let _ = events.send(Event::Redial { name, waits });
        });
    }

    fn on_redial(&mut self, name: String, waits: Vec<Duration>) {
        if self.is_hidden() || self.is_linked(&name) || self.dialing.contains(&name) {
            return;
        }
        match self.inboxes().remove(&name).filter(|_| self.config.contacts.get(&name).is_some()) {
            Some(inbox) => self.dial(name, inbox, waits),
            None => drop(self.tried.remove(&name)),
        }
    }

    fn publish_linked(&self) {
        let mut linked: BTreeSet<String> = {
            let routes = self.routes.lock().unwrap();
            routes.dialed.keys().chain(routes.present.iter()).cloned().collect()
        };
        linked.retain(|name| self.config.contacts.get(name).is_some());
        self.linked.send_if_modified(|current| {
            let changed = *current != linked;
            *current = linked;
            changed
        });
    }

    async fn shutdown(&mut self, events: &mut mpsc::UnboundedReceiver<Event>) {
        if let Some(renewing) = self.returning.take() {
            renewing.abort();
        }
        // Logins that succeeded just now: closed as the others are, not cut off.
        while let Ok(event) = events.try_recv() {
            if let Event::Returned { result: Ok(client), .. } | Event::Dialed { result: Ok(client), .. } = event {
                self.retiring.push(client);
            }
        }
        let (local, dialed) = {
            let mut routes = self.routes.lock().unwrap();
            (routes.local.clone(), std::mem::take(&mut routes.dialed).into_values())
        };
        self.retire_timers.abort_all();
        let mut closing = JoinSet::new();
        let retiring = std::mem::take(&mut self.retiring);
        for client in dialed.map(|d| d.client).chain(retiring).chain([local]) {
            closing.spawn(async move { client.close().await });
        }
        while closing.join_next().await.is_some() {}
        self.network.stop().await;
        self.linked.send_if_modified(|current| {
            let changed = !current.is_empty();
            current.clear();
            changed
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Notices(Mutex<Vec<String>>);

    impl Listener for Notices {
        fn on_message(&self, _: &str, _: &str, _: Option<&str>) {}
        fn on_notice(&self, text: &str) {
            self.0.lock().unwrap().push(text.into());
        }
        fn on_file(&self, _: &str, _: &str, _: u64, _: &std::path::Path, _: Option<&str>) {}
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn your_own_login_is_renewed_when_it_drops_and_the_chat_ends_only_if_it_keeps_dropping() {
        let dir = tempfile::tempdir().unwrap();
        let host = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
        let (cert, key) = crate::tls::ensure_certificate(dir.path(), host).unwrap();
        let own = Relay::new(host, 7878, Some(crate::tls::certificate_fingerprint(&cert).unwrap())).unwrap();
        let identity = Arc::new(Signer::generate());
        let mut relay =
            RelayConfig::new(host, identity.clone(), Some(crate::tls::server_config(&cert, &key).unwrap()), crate::logging::silent());
        relay.members = Some(Arc::new(HashMap::from([("alice".to_string(), *identity.public())])));
        let notices = Arc::new(Notices::default());
        let config = MeshConfig {
            username: "alice".into(),
            identity,
            contacts: Arc::new(HashMap::<String, PublicIdentity>::new()),
            inboxes: Arc::new(Mutex::new(BTreeMap::new())),
            listener: notices.clone(),
            files: Arc::new(|| None),
            options: Options::default(),
            timing: Timing { returns: vec![Duration::ZERO, Duration::from_millis(100)], ..Timing::default() },
            own,
            proxy: Place::here(9),
        };
        let mesh = Mesh::start(config, Inbox::start(relay, "alice", 0).await.unwrap()).await.unwrap();
        let login = || mesh.inner.routes.lock().unwrap().local.clone();
        // none of these lasts, so each drop leaves one try less
        for drops in 1..=2 {
            login().close().await;
            // what is sent meanwhile waits for the new login: that bob is offline is said in a notice
            let sent = mesh.send(&Conversation::Direct("bob".into()), "hi").await;
            assert!(sent.as_ref().err().is_none_or(|e| !e.0.contains("not connected")), "{sent:?}");
            assert!(!mesh.is_closed() && !login().is_closed());
            let again = notices.0.lock().unwrap().iter().filter(|n| n.contains("connected to your inbox again")).count();
            assert_eq!(again, drops);
        }
        login().close().await;
        tokio::time::timeout(Duration::from_secs(10), mesh.closed()).await.expect("ended");
        assert!(notices.0.lock().unwrap().iter().any(|n| n.contains("the chat has ended")));
        assert!(mesh.linked().is_empty());
        mesh.close().await; // returns at once
    }

    #[test]
    fn a_link_to_a_friends_inbox_knows_that_friend_only() {
        let (bob, carol) = (*Signer::generate().public(), *Signer::generate().public());
        let everyone: Arc<dyn Contacts> = Arc::new(HashMap::from([("bob".to_string(), bob), ("carol".to_string(), carol)]));
        let only = Only { contacts: everyone.clone(), name: "bob".into() };
        assert_eq!((only.get("bob"), only.get("carol"), only.get("dave")), (Some(bob), None, None));
        // and it follows the contact list: bob removed, nobody
        let removed = Only { contacts: Arc::new(HashMap::<String, PublicIdentity>::new()), name: "bob".into() };
        assert_eq!(removed.get("bob"), None);
    }
}
