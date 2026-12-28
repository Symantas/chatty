// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

#![allow(clippy::type_complexity)]
//! A real relay server and several clients over localhost.
#![allow(dead_code)]

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use chatty::chats::Conversation;
use chatty::client::{Client, Contacts, Listener, LoginError, Options, Security, Target};
use chatty::crypto::{Certificate, Identity, Proof, PublicIdentity, Signer};
use chatty::files::FileInbox;
use chatty::logging;
use chatty::protocol::{FrameReader, FrameWriter, Login, Message, ProtocolError};
use chatty::server::{Limits, Meddler, RelayConfig, RelayServer};
use tokio::sync::mpsc;

/// How long to wait for what must happen. It takes milliseconds, except on a
/// computer that is busy or stands still for some seconds, as GitHub's do now
/// and then.
pub const TIMEOUT: Duration = Duration::from_secs(30);
pub const HOST: &str = "127.0.0.1";

/// The owner of every relay in the tests that is not somebody's own.
pub fn host() -> Arc<Signer> {
    static OWNER: std::sync::OnceLock<Arc<Signer>> = std::sync::OnceLock::new();
    OWNER.get_or_init(|| Arc::new(Signer::generate())).clone()
}

/// The host's relay on this port, without TLS.
pub fn plain_target(port: u16) -> Target {
    Target::new(HOST, port, Security::Plain, *host().public())
}

/// The steps of a login, made by hand, for tests that change some part of it.
/// Every part is as an honest visitor of the host's relay without TLS would have it.
#[derive(Clone)]
pub struct Visit {
    pub owner: PublicIdentity,
    pub server: String,
    pub binding: [u8; 32],
    pub nonce: [u8; 32],
}

impl Default for Visit {
    fn default() -> Visit {
        Visit { owner: *host().public(), server: HOST.into(), binding: [0; 32], nonce: chatty::crypto::random_bytes() }
    }
}

impl Visit {
    pub fn login(&self) -> Login<'_> {
        Login { owner: &self.owner, server: &self.server, binding: &self.binding, nonce: &self.nonce }
    }

    pub fn hello(&self) -> Message {
        Message::Hello { nonce: self.nonce, proof: self.login().knock() }
    }

    /// The answer to a challenge with `nonce`.
    pub fn auth(&self, nonce: &[u8; 32], username: &str, identity: &Signer) -> Message {
        let proof = identity.sign(|by| self.login().visitor_payload(nonce, identity.public(), username, by)).unwrap();
        Message::Auth { username: username.into(), identity: *identity.public().raw(), proof }
    }

    /// Log in, up to the relay's last word.
    pub async fn run<R, W>(
        &self,
        reader: &mut FrameReader<R>,
        writer: &mut FrameWriter<W>,
        username: &str,
        identity: &Signer,
    ) -> Result<Message, ProtocolError>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        writer.send(&self.hello()).await?;
        let Message::Challenge { nonce, .. } = reader.receive().await? else { panic!("no challenge") };
        writer.send(&self.auth(&nonce, username, identity)).await?;
        reader.receive().await
    }
}

/// What a Chatty signs whose clock says `now`, or that plays back what was signed then.
pub fn proof_at(identity: &Identity, now: SystemTime, payload: impl FnOnce(&Certificate) -> Vec<u8>) -> Proof {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(&[42; 32]);
    let from = now.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() / 3600 * 3600;
    let said = [&[1], key.verifying_key().as_bytes().as_slice(), &from.to_be_bytes(), &(from + 25 * 3600).to_be_bytes()].concat();
    let signature = identity.sign(&[b"chatty/helper-key/v1", identity.public().raw().as_slice(), &said].concat());
    let certificate = Certificate::from_bytes([said.as_slice(), &signature].concat().try_into().unwrap());
    Proof { certificate, signature: key.sign(&payload(&certificate)).to_bytes() }
}

/// What the relay `server` of `owner`, without TLS, answers a hello with `nonce`.
pub fn challenge(nonce: &[u8; 32], owner: &Signer, server: &str) -> Message {
    let visit = Visit { owner: *owner.public(), server: server.into(), nonce: *nonce, ..Visit::default() };
    Message::Challenge { nonce: [9; 32], server: server.into(), proof: owner.sign(|by| visit.login().owner_payload(&[9; 32], by)).unwrap() }
}

pub type Received = (String, String, Option<String>);

/// What a client showed its user.
pub struct Recorder {
    messages: tokio::sync::Mutex<mpsc::UnboundedReceiver<Received>>,
    sender: mpsc::UnboundedSender<Received>,
    pub notices: Mutex<Vec<String>>,
    pub files: Mutex<Vec<(String, String, u64, PathBuf, Option<String>)>>,
}

impl Default for Recorder {
    fn default() -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();
        Recorder { messages: tokio::sync::Mutex::new(receiver), sender, notices: Mutex::default(), files: Mutex::default() }
    }
}

impl Listener for Recorder {
    fn on_message(&self, sender: &str, text: &str, group: Option<&str>) {
        let _ = self.sender.send((sender.into(), text.into(), group.map(Into::into)));
    }
    fn on_notice(&self, text: &str) {
        self.notices.lock().unwrap().push(text.into());
    }
    fn on_file(&self, sender: &str, name: &str, size: u64, path: &Path, group: Option<&str>) {
        self.files.lock().unwrap().push((sender.into(), name.into(), size, path.into(), group.map(Into::into)));
    }
}

impl Recorder {
    pub async fn next_message(&self) -> Received {
        let mut messages = self.messages.lock().await;
        tokio::time::timeout(TIMEOUT, messages.recv()).await.expect("no message in time").expect("open")
    }

    pub async fn next_text(&self) -> String {
        self.next_message().await.1
    }

    pub fn no_messages(&self) -> bool {
        self.messages.try_lock().map(|mut m| m.try_recv().is_err()).unwrap_or(false)
    }

    pub fn notices(&self) -> Vec<String> {
        self.notices.lock().unwrap().clone()
    }

    pub fn has_notice(&self, words: &[&str]) -> bool {
        self.notices().iter().any(|n| words.iter().all(|w| n.contains(w)))
    }

    pub async fn wait_for_notice(&self, words: &[&str]) {
        let found = until(|| self.has_notice(words)).await;
        assert!(found, "no notice with {words:?}; got {:?}", self.notices());
    }

    /// Notices about delivery accounting.
    pub fn accounting(&self) -> Vec<String> {
        self.notices().into_iter().filter(|n| ["missing", "never delivered", "not confirmed"].iter().any(|w| n.contains(w))).collect()
    }
}

/// Wait (up to TIMEOUT) for `condition`.
pub async fn until(mut condition: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while !condition() {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    true
}

pub fn fast() -> Options {
    Options { ack_delay: Duration::from_millis(50), confirm_timeout: Duration::from_millis(500), ..Options::default() }
}

/// Contacts with one group.
pub struct Friends {
    pub keys: HashMap<String, PublicIdentity>,
    pub group: (String, Vec<String>),
}

impl Contacts for Friends {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        self.keys.get(name).copied()
    }
    fn group(&self, name: &str) -> Vec<String> {
        if name == self.group.0 {
            self.group.1.clone()
        } else {
            Vec::new()
        }
    }
}

/// Records every routed message as the relay sees it, and lets a test meddle with them.
#[derive(Default)]
pub struct Spy {
    pub routed: Mutex<Vec<(String, Message)>>,
    #[allow(clippy::type_complexity)]
    pub meddle: Mutex<Option<Box<dyn FnMut(&str, Message) -> Option<Message> + Send>>>,
}

impl Spy {
    pub fn ciphers(&self, sender: &str) -> Vec<Message> {
        self.routed
            .lock()
            .unwrap()
            .iter()
            .filter(|(s, m)| s == sender && matches!(m, Message::Cipher { .. }))
            .map(|(_, m)| m.clone())
            .collect()
    }

    pub fn set(&self, meddle: impl FnMut(&str, Message) -> Option<Message> + Send + 'static) {
        *self.meddle.lock().unwrap() = Some(Box::new(meddle));
    }

    pub fn clear(&self) {
        *self.meddle.lock().unwrap() = None;
    }
}

pub struct Network {
    pub server: RelayServer,
    pub spy: Arc<Spy>,
    pub identities: HashMap<String, Arc<Signer>>,
    pub clients: HashMap<String, Client>,
    pub listeners: HashMap<String, Arc<Recorder>>,
    /// Everything the relay logged, at every level (`--verbose` included).
    pub relay_log: Arc<Mutex<Vec<(logging::Level, String)>>>,
}

impl Network {
    pub async fn new(names: &[&str]) -> Network {
        Network::with_limits(names, Limits::default(), None).await
    }

    pub async fn with_limits(names: &[&str], limits: Limits, members: Option<Arc<dyn Contacts>>) -> Network {
        Network::with_owner(names, limits, members, None).await
    }

    /// `owner`'s inbox: it carries messages only to and from `owner`.
    pub async fn inbox(names: &[&str], owner: &str) -> Network {
        Network::with_owner(names, Limits::default(), None, Some(owner)).await
    }

    async fn with_owner(names: &[&str], limits: Limits, members: Option<Arc<dyn Contacts>>, owner: Option<&str>) -> Network {
        let spy = Arc::new(Spy::default());
        let seen = spy.clone();
        let meddler: Meddler = Arc::new(move |sender: &str, message: Message| {
            seen.routed.lock().unwrap().push((sender.to_owned(), message.clone()));
            match seen.meddle.lock().unwrap().as_mut() {
                Some(meddle) => meddle(sender, message),
                None => Some(message),
            }
        });
        let relay_log = Arc::new(Mutex::new(Vec::new()));
        let record = relay_log.clone();
        let log: logging::Log = Arc::new(move |level, text: &str| record.lock().unwrap().push((level, text.to_owned())));
        let mut config = RelayConfig::new(HOST, host(), None, log);
        config.limits = limits;
        config.members = members;
        config.meddle = Some(meddler);
        config.owner = owner.map(str::to_owned);
        let server = RelayServer::start(config, HOST, 0).await.unwrap();
        let identities = names.iter().map(|n| (n.to_string(), Arc::new(Signer::generate()))).collect();
        Network { server, spy, identities, clients: HashMap::new(), listeners: HashMap::new(), relay_log }
    }

    pub fn target(&self) -> Target {
        plain_target(self.server.port())
    }

    /// Everyone knows everyone.
    pub fn everyone_but(&self, name: &str) -> Arc<dyn Contacts> {
        let contacts: HashMap<String, PublicIdentity> =
            self.identities.iter().filter(|(n, _)| *n != name).map(|(n, i)| (n.clone(), *i.public())).collect();
        Arc::new(Mutex::new(contacts))
    }

    pub async fn join(&mut self, name: &str, options: Options) -> (Client, Arc<Recorder>) {
        let contacts = self.everyone_but(name);
        self.join_with(name, options, contacts, None).await.unwrap()
    }

    /// Everyone else in the network is in this one's group "friends".
    pub async fn join_group(&mut self, name: &str, options: Options) -> (Client, Arc<Recorder>) {
        let keys: HashMap<String, PublicIdentity> =
            self.identities.iter().filter(|(n, _)| *n != name).map(|(n, i)| (n.clone(), *i.public())).collect();
        let group = ("friends".to_owned(), keys.keys().cloned().collect());
        self.join_with(name, options, Arc::new(Friends { keys, group }), None).await.unwrap()
    }

    pub async fn join_with(
        &mut self,
        name: &str,
        options: Options,
        contacts: Arc<dyn Contacts>,
        inbox: Option<Box<dyn FnOnce(Arc<Recorder>) -> FileInbox>>,
    ) -> Result<(Client, Arc<Recorder>), LoginError> {
        let identity = self.identities.entry(name.to_owned()).or_insert_with(|| Arc::new(Signer::generate())).clone();
        let recorder = Arc::new(Recorder::default());
        let inbox = inbox.map(|make| make(recorder.clone()));
        let client = Client::connect(name, identity, contacts, recorder.clone(), inbox, options, &self.target()).await?;
        self.clients.insert(name.to_owned(), client.clone());
        self.listeners.insert(name.to_owned(), recorder.clone());
        Ok((client, recorder))
    }

    pub async fn close(mut self) {
        for client in self.clients.values() {
            let _ = tokio::time::timeout(TIMEOUT, client.close()).await;
        }
        self.server.stop().await;
    }
}

pub fn direct(name: &str) -> Conversation {
    Conversation::Direct(name.to_owned())
}

pub fn group(name: &str, members: &[&str]) -> Conversation {
    Conversation::group_chat(name, members.iter().map(|m| m.to_string()).collect()).unwrap()
}

pub fn run<F: Future<Output = ()>>(future: F) {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap().block_on(future)
}

/// A fake (malicious) relay with one real client logged in to it: the test
/// plays the relay and every other user, with hand-made messages.
pub struct FakeRelay {
    pub client: Client,
    pub identity: Arc<Signer>,
    pub recorder: Arc<Recorder>,
    pub reader: chatty::protocol::FrameReader<tokio::net::tcp::OwnedReadHalf>,
    pub writer: chatty::protocol::FrameWriter<tokio::net::tcp::OwnedWriteHalf>,
}

impl FakeRelay {
    /// Log `name` (holding `identity`, knowing `contacts`) in to a fake relay.
    pub async fn start(name: &str, identity: Arc<Signer>, contacts: &[(&str, PublicIdentity)], options: Options) -> FakeRelay {
        let listener = tokio::net::TcpListener::bind((HOST, 0)).await.unwrap();
        Self::start_on(listener, name, identity, contacts, options).await
    }

    /// The same, on a listening socket the test set up.
    pub async fn start_on(
        listener: tokio::net::TcpListener,
        name: &str,
        identity: Arc<Signer>,
        contacts: &[(&str, PublicIdentity)],
        options: Options,
    ) -> FakeRelay {
        let port = listener.local_addr().unwrap().port();
        let contacts: HashMap<String, PublicIdentity> = contacts.iter().map(|(n, k)| (n.to_string(), *k)).collect();
        let recorder = Arc::new(Recorder::default());
        let (listening, username, own) = (recorder.clone(), name.to_owned(), identity.clone());
        let target = plain_target(port);
        let connecting = tokio::spawn(async move {
            Client::connect(&username, own, Arc::new(Mutex::new(contacts)), listening, None, options, &target).await.unwrap()
        });
        let (socket, _) = listener.accept().await.unwrap();
        let (read, write) = socket.into_split();
        let (mut reader, mut writer) = (FrameReader::new(read, None), FrameWriter::new(write));
        let Message::Hello { nonce, .. } = reader.receive().await.unwrap() else { panic!("no hello") };
        writer.send(&challenge(&nonce, &host(), HOST)).await.unwrap();
        let Message::Auth { .. } = reader.receive().await.unwrap() else { panic!("no auth") };
        writer.send(&Message::Welcome).await.unwrap();
        let client = connecting.await.unwrap();
        FakeRelay { client, identity, recorder, reader, writer }
    }

    pub fn key(&self) -> PublicIdentity {
        *self.identity.public()
    }

    pub async fn send(&mut self, message: &Message) {
        self.writer.send(message).await.unwrap();
    }

    /// The next message the client sends that is not a ping, or None if it sends nothing for a while.
    pub async fn next(&mut self) -> Option<Message> {
        loop {
            match tokio::time::timeout(Duration::from_millis(400), self.reader.receive()).await {
                Err(_) => return None,
                Ok(Ok(Message::Ping)) => continue,
                Ok(message) => return Some(message.unwrap()),
            }
        }
    }
}

/// A data folder (`XDG_DATA_HOME`) with Chatty's own Tor in it, got from torproject.org as Chatty gets it.
pub fn data_with_tor() -> &'static std::path::Path {
    static DATA: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    DATA.get_or_init(|| {
        // Kept for the next test program: Tor is downloaded once.
        let data = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("data with tor");
        let home = data.join("chatty").join("tor");
        if chatty::tor_bundle::own_in(&home).is_err() {
            chatty::tor_bundle::get_into(&home, &|_| {}).unwrap();
        }
        data
    })
}

/// For a stand-in Tor that is a shell script: say where it takes connections, as the real one does.
#[allow(dead_code)]
pub const SAYS_ITS_SOCKS: &str = r#"for a in "$@"; do case "$a" in
127.0.0.1:auto*) s=127.0.0.1:9 ;;
unix:*) s=$(echo "$a" | sed 's/^unix:"\(.*\)".*$/\1/') ;;
esac; done; echo "[notice] Opened Socks listener connection (ready) on $s""#;
