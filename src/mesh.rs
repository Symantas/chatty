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
//! times, by the side that dialed it.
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
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use crate::chats::Conversation;
use crate::client::{not_sent_to, Client, ClientError, Contacts, Listener, LoginError, LoginFailure, Options, Security, Target};
use crate::crypto::{Identity, PublicIdentity};
use crate::files::{FileInbox, FilePart, OutgoingFile};
use crate::keystore::Relay;
use crate::server::{RelayConfig, RelayServer, StartError};
use crate::tor;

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
    /// Else someone who answers and hangs up would be dialed without end.
    pub redial: Vec<Duration>,
    pub lasted: Duration,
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
            retire_after: Duration::from_secs(30),
            check_every: Duration::from_secs(5),
            dial_timeout: tor::CONNECT_TIMEOUT,
        }
    }
}

pub struct MeshConfig {
    pub username: String,
    pub identity: Arc<Identity>,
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
    /// Tor's SOCKS port, for dialing friends' inboxes.
    pub proxy: SocketAddr,
}

/// Your inbox, running: a relay on 127.0.0.1 that carries messages only to
/// and from you, and tells the mesh who arrives and leaves.
pub struct Inbox {
    server: RelayServer,
    presence: mpsc::UnboundedReceiver<String>,
    tor_port: u16,
}

impl Inbox {
    /// Start it on 127.0.0.1:`port` (0: any free port), for `owner`. Its onion
    /// service must point at [`Inbox::tor_port`], which takes connections from
    /// Tor only (each must start with Tor's PROXY header).
    pub async fn start(mut config: RelayConfig, owner: &str, port: u16) -> Result<Inbox, StartError> {
        let (told, presence) = mpsc::unbounded_channel();
        config.owner = Some(owner.to_owned());
        config.on_presence = Some(Arc::new(move |name: &str, _| {
            let _ = told.send(name.to_owned());
        }));
        let mut server = RelayServer::start(config, "127.0.0.1", port).await?;
        match server.accept_from_tor().await {
            Ok(tor_port) => Ok(Inbox { server, presence, tor_port }),
            Err(e) => {
                server.stop().await;
                Err(StartError::Io(e))
            }
        }
    }

    /// Where your own Chatty logs in to it.
    pub fn port(&self) -> u16 {
        self.server.port()
    }

    /// Stop it (when it is not handed to a [`Mesh`]).
    pub async fn stop(&mut self) {
        self.server.stop().await;
    }

    /// Where its onion service points.
    pub fn tor_port(&self) -> u16 {
        self.tor_port
    }
}

/// Relay-free chat: your inbox, and a link to each friend online. Cloning
/// gives another handle to the same mesh.
#[derive(Clone)]
pub struct Mesh {
    inner: Arc<Inner>,
}

struct Inner {
    /// Logged in to your own inbox.
    local: Client,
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
#[derive(Default)]
struct Routes {
    /// Friends at your inbox now.
    present: HashSet<String>,
    /// The links you dialed, by friend.
    dialed: HashMap<String, Dialed>,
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
    Close(Option<oneshot::Sender<()>>),
}

impl Mesh {
    /// Log in to your own inbox, then dial each contact's. Fails only if your
    /// own inbox does not take you (it then stops).
    pub async fn start(config: MeshConfig, mut inbox: Inbox) -> Result<Mesh, LoginError> {
        let Some(pin) = config.own.fingerprint else {
            inbox.server.stop().await;
            return Err(LoginError { message: "your inbox has no certificate".into(), kind: LoginFailure::Other });
        };
        let mut target = Target::new("127.0.0.1", inbox.port(), Security::Pinned(pin));
        target.name = Some(config.own.host.clone());
        let files = (config.files)();
        let local = Client::connect(
            &config.username,
            config.identity.clone(),
            config.contacts.clone(),
            config.listener.clone(),
            files,
            config.options,
            &target,
        )
        .await;
        let local = match local {
            Ok(local) => local,
            Err(e) => {
                inbox.server.stop().await;
                return Err(e);
            }
        };
        let (events, receiver) = mpsc::unbounded_channel();
        let (linked_tx, linked) = watch::channel(BTreeSet::new());
        let (stopped_tx, stopped) = watch::channel(false);
        let routes = Arc::new(Mutex::new(Routes::default()));
        let listener = config.listener.clone();
        let coordinator = Coordinator {
            config,
            server: inbox.server,
            local: local.clone(),
            routes: routes.clone(),
            events: events.clone(),
            dialing: HashSet::new(),
            tried: HashMap::new(),
            told: HashSet::new(),
            short_links: HashMap::new(),
            retiring: Vec::new(),
            retire_timers: JoinSet::new(),
            next_id: 0,
            linked: linked_tx,
        };
        tokio::spawn(async move {
            coordinator.run(inbox.presence, receiver).await;
            let _ = stopped_tx.send(true);
        });
        Ok(Mesh { inner: Arc::new(Inner { local, routes, events, listener, linked, stopped }) })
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

    /// Where a message to `name` goes (see the module's documentation). The
    /// number tells routes apart (0: your inbox).
    fn route(&self, name: &str) -> (u64, Client) {
        let routes = self.inner.routes.lock().unwrap();
        match routes.dialed.get(name) {
            Some(dialed) if !routes.present.contains(name) => (dialed.id, dialed.client.clone()),
            _ => (0, self.inner.local.clone()),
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

    /// Send a text: one encrypted copy per recipient, each over its link. An
    /// error means nobody was sent it; who alone was not is said in a notice.
    pub async fn send(&self, conversation: &Conversation, text: &str) -> Result<(), ClientError> {
        let (mut failed, mut sent) = (Vec::new(), false);
        for (client, part) in self.split(conversation) {
            match client.send(&part, text).await {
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
        let mut sending = JoinSet::new();
        let mut progress = Some(progress);
        for (client, part) in self.split(conversation) {
            let parts = file.parts().map_err(|e| ClientError(e.0))?;
            let mut shown = progress.take().unwrap_or_else(|| Box::new(|_: &FilePart| {}));
            sending.spawn(async move { client.send_file(&part, parts, |p| shown(p)).await });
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
    server: RelayServer,
    local: Client,
    routes: Arc<Mutex<Routes>>,
    events: mpsc::UnboundedSender<Event>,
    dialing: HashSet<String>,
    /// The address last dialed for each friend: a new one starts the dialing
    /// (see [`Timing::first`]), then only a link that drops does.
    tried: HashMap<String, Relay>,
    /// Friends whose inbox turned you away, told once.
    told: HashSet<String>,
    /// How many links in a row dropped soon (see [`Timing::redial`]), by friend.
    short_links: HashMap<String, usize>,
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
        let local = self.local.clone();
        loop {
            tokio::select! {
                Some(name) = presence.recv() => self.on_presence(&name),
                Some(event) = events.recv() => match event {
                    Event::Dialed { name, inbox, waits, result } => self.on_dialed(name, inbox, waits, result),
                    Event::Dropped { name, id } => self.on_dropped(&name, id),
                    Event::Redial { name, waits } => self.on_redial(name, waits),
                    Event::Close(done) => {
                        self.shutdown().await;
                        if let Some(done) = done {
                            let _ = done.send(());
                        }
                        return;
                    }
                },
                _ = checking.tick() => self.check(),
                _ = local.closed() => {
                    self.config.listener.on_notice("your inbox stopped: relay-free chat has ended");
                    self.shutdown().await;
                    return;
                }
            }
            self.publish_linked();
        }
    }

    fn me_lower_than(&self, name: &str) -> Option<bool> {
        let theirs = self.config.contacts.get(name)?;
        Some(self.config.identity.public().raw() < theirs.raw())
    }

    fn is_present(&self, name: &str) -> bool {
        self.routes.lock().unwrap().present.contains(name)
    }

    fn is_linked(&self, name: &str) -> bool {
        let routes = self.routes.lock().unwrap();
        routes.present.contains(name) || routes.dialed.contains_key(name)
    }

    fn on_presence(&mut self, name: &str) {
        if name == self.config.username {
            return;
        }
        // The relay's word is a hint (a reconnect can report out of order): ask it.
        if self.server.is_online(name) {
            self.routes.lock().unwrap().present.insert(name.to_owned());
            self.short_links.remove(name); // they came by themselves
            self.settle(name);
        } else {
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

    fn retire(&mut self, client: Client, after: Duration) {
        self.retiring.push(client.clone());
        self.retire_timers.spawn(async move {
            tokio::time::sleep(after).await;
            client.close().await;
        });
    }

    /// Close links to removed contacts (or old addresses); dial new ones.
    fn check(&mut self) {
        while self.retire_timers.try_join_next().is_some() {}
        self.retiring.retain(|client| !client.is_closed());
        let inboxes = self.config.inboxes.all();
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
        for (name, inbox) in inboxes {
            let new_address = self.tried.get(&name) != Some(&inbox);
            if new_address && self.config.contacts.get(&name).is_some() && !self.is_linked(&name) && !self.dialing.contains(&name) {
                self.dial(name, inbox, self.config.timing.first.clone());
            }
        }
    }

    fn dial(&mut self, name: String, inbox: Relay, waits: Vec<Duration>) {
        let Some(pin) = inbox.fingerprint else { return };
        self.dialing.insert(name.clone());
        self.tried.insert(name.clone(), inbox.clone());
        let mut target = Target::new(&inbox.host, inbox.port, Security::Pinned(pin));
        target.proxy = Some(self.config.proxy);
        target.timeout = self.config.timing.dial_timeout;
        let config = &self.config;
        let (username, identity, listener, options) =
            (config.username.clone(), config.identity.clone(), config.listener.clone(), config.options);
        let contacts: Arc<dyn Contacts> = Arc::new(Only { contacts: config.contacts.clone(), name: name.clone() });
        let files = (config.files)();
        let events = self.events.clone();
        tokio::spawn(async move {
            let result = Client::connect(&username, identity, contacts, listener, files, options, &target).await;
            let _ = events.send(Event::Dialed { name, inbox, waits, result });
        });
    }

    fn on_dialed(&mut self, name: String, inbox: Relay, waits: Vec<Duration>, result: Result<Client, LoginError>) {
        self.dialing.remove(&name);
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
        let current = self.config.inboxes.all().get(&name) == Some(&inbox) && self.config.contacts.get(&name).is_some();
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
            LoginFailure::NotMember => {
                format!("{name}'s inbox did not let you in: they have not added you yet (send them your invite code)")
            }
            LoginFailure::PinMismatch => format!(
                "{name}'s inbox showed another certificate than the one in their invite code: nothing was sent there. Ask {name} \
                 for their invite code again"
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
    fn schedule_redial(&mut self, name: String, mut waits: Vec<Duration>) {
        if waits.is_empty() {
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
        if self.is_linked(&name) || self.dialing.contains(&name) {
            return;
        }
        match self.config.inboxes.all().remove(&name).filter(|_| self.config.contacts.get(&name).is_some()) {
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

    async fn shutdown(&mut self) {
        let dialed: Vec<Dialed> = self.routes.lock().unwrap().dialed.drain().map(|(_, dialed)| dialed).collect();
        self.retire_timers.abort_all();
        let mut closing = JoinSet::new();
        let retiring = std::mem::take(&mut self.retiring);
        for client in dialed.into_iter().map(|d| d.client).chain(retiring).chain([self.local.clone()]) {
            closing.spawn(async move { client.close().await });
        }
        while closing.join_next().await.is_some() {}
        self.server.stop().await;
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

    #[test]
    fn a_link_to_a_friends_inbox_knows_that_friend_only() {
        let (bob, carol) = (*Identity::generate().public(), *Identity::generate().public());
        let everyone: Arc<dyn Contacts> = Arc::new(HashMap::from([("bob".to_string(), bob), ("carol".to_string(), carol)]));
        let only = Only { contacts: everyone.clone(), name: "bob".into() };
        assert_eq!((only.get("bob"), only.get("carol"), only.get("dave")), (Some(bob), None, None));
        // and it follows the contact list: bob removed, nobody
        let removed = Only { contacts: Arc::new(HashMap::<String, PublicIdentity>::new()), name: "bob".into() };
        assert_eq!(removed.get("bob"), None);
    }
}
