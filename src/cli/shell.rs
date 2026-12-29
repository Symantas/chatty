// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What you type in the chat and what it shows, whatever the screen.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};

use tokio::sync::{oneshot, watch};

use crate::app::ChatList;
use crate::chats::Conversation;
use crate::client::{ClientError, Contacts, Listener};
use crate::crypto::PublicIdentity;
use crate::files::{clean_name, file_saved, human_size, FilePart, OutgoingFile, Prepares, PreparesHere};
use crate::invite::Invite;
use crate::keystore::{KeyStore, KeyStoreError, Relay};
use crate::mesh::Mesh;
use crate::screen::{chat_key, notice, BoxFuture, Clear, Line, Screen, Style, YES_OR_NO};

use super::*;

/// The store's contacts, re-read on every access.
///
/// A chat can run for hours: removing or re-keying a compromised contact in
/// another terminal must take effect in it at once, not after a restart.
/// Fails closed: a store that cannot be trusted has no contacts. (One that only
/// cannot be read just now has those it had, see [`KeyStore::snapshot`].)
pub struct LiveContacts(pub Arc<KeyStore>);

impl Contacts for LiveContacts {
    fn get(&self, name: &str) -> Option<PublicIdentity> {
        self.0.contact(name).ok().flatten()
    }

    fn group(&self, name: &str) -> Vec<String> {
        self.0.group(name).ok().flatten().unwrap_or_default()
    }
}

pub struct TerminalListener {
    screen: Arc<dyn Screen>,
    store: Arc<KeyStore>,
    pub(super) clock: fn() -> String,
}

impl TerminalListener {
    pub fn new(screen: Arc<dyn Screen>, store: Arc<KeyStore>) -> TerminalListener {
        TerminalListener { screen, store, clock }
    }

    /// The group label to show, and the chat the line goes to.
    fn place(&self, sender: &str, group: Option<&str>) -> (Vec<(Style, String)>, String) {
        let Some(group) = group else { return (vec![], chat_key(sender, false)) };
        // The sender picks the label, so confirm it against *your* groups.
        let members = self.store.group(group).ok().flatten().unwrap_or_default();
        if members.iter().any(|m| m == sender) {
            return (vec![(Style::Group, format!("[{group}] "))], chat_key(group, true));
        }
        // Not your group: it goes to the sender's own chat, with the label marked.
        (vec![(Style::Warning, format!("[{group} (unconfirmed)] "))], chat_key(sender, false))
    }

    fn line(&self, sender: &str, group: Option<&str>, style: Style, text: String) -> Line {
        let (place, chat) = self.place(sender, group);
        let mut parts = vec![(Style::Time, format!("[{}] ", (self.clock)()))];
        parts.extend(place);
        parts.push((Style::Sender, sender.to_owned()));
        parts.push((style, text));
        Line::new(parts).in_chat(chat, true)
    }
}

impl Listener for TerminalListener {
    fn on_message(&self, sender: &str, text: &str, group: Option<&str>) {
        self.screen.show(self.line(sender, group, Style::Plain, format!(": {text}")));
    }

    fn on_notice(&self, text: &str) {
        self.screen.show(notice(text));
    }

    fn on_file(&self, sender: &str, name: &str, size: u64, path: &Path, group: Option<&str>) {
        self.screen.show(self.line(sender, group, Style::File, format!(" {}", file_saved(name, size, path))));
    }
}

/// What the chat shell needs from the client: sending (a stand-in in tests).
pub trait Messenger: Send + Sync {
    fn send<'a>(&'a self, conversation: &'a Conversation, text: &'a str) -> BoxFuture<'a, std::result::Result<(), ClientError>>;
    fn send_file(
        &self,
        conversation: Conversation,
        file: OutgoingFile,
        progress: Box<dyn FnMut(&FilePart) + Send>,
    ) -> BoxFuture<'static, std::result::Result<(), ClientError>>;

    /// Connect with those in it who must be connected to first.
    fn reach<'a>(&'a self, _: &'a Conversation) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Send to those who are connected with, and connect with nobody for it.
    fn send_now<'a>(&'a self, conversation: &'a Conversation, text: &'a str) -> BoxFuture<'a, std::result::Result<(), ClientError>> {
        self.send(conversation, text)
    }

    /// Who must be connected to first, as you appear offline: that takes a while.
    fn to_dial(&self, _: &Conversation) -> Vec<String> {
        vec![]
    }
}

/// Appearing online or offline: what to say of it once it is done, or why it is not.
pub trait Appear: Send + Sync {
    fn appear(&self, online: bool) -> BoxFuture<'_, std::result::Result<String, String>>;
}

impl Messenger for Mesh {
    fn send<'a>(&'a self, conversation: &'a Conversation, text: &'a str) -> BoxFuture<'a, std::result::Result<(), ClientError>> {
        Box::pin(Mesh::send(self, conversation, text))
    }

    fn send_file(
        &self,
        conversation: Conversation,
        file: OutgoingFile,
        progress: Box<dyn FnMut(&FilePart) + Send>,
    ) -> BoxFuture<'static, std::result::Result<(), ClientError>> {
        let mesh = self.clone();
        Box::pin(async move { Mesh::send_file(&mesh, &conversation, &file, progress).await })
    }

    fn reach<'a>(&'a self, conversation: &'a Conversation) -> BoxFuture<'a, ()> {
        Box::pin(Mesh::reach(self, conversation))
    }

    fn send_now<'a>(&'a self, conversation: &'a Conversation, text: &'a str) -> BoxFuture<'a, std::result::Result<(), ClientError>> {
        Box::pin(Mesh::send_now(self, conversation, text))
    }

    fn to_dial(&self, conversation: &Conversation) -> Vec<String> {
        Mesh::to_dial(self, conversation)
    }
}

/// What the chat shell shares with the app: who you talk to.
pub struct ChatState {
    pub store: Arc<KeyStore>,
    pub current: Mutex<Option<Conversation>>,
    /// The friends you are linked with now.
    pub linked: Option<watch::Receiver<BTreeSet<String>>>,
}

/// Who a typed name means.
pub(super) enum Named {
    Chat(Conversation),
    Nobody,
    /// A contact and a group: a message for one must not go to the other.
    Both,
}

/// How to say which of the two you mean.
pub(super) fn which(name: &str) -> String {
    format!("you have a contact and a group called {name}: write @{name} for the contact, or [{name}] for the group")
}

impl ChatState {
    /// The group, or the contact, called `name`.
    pub(super) fn find(&self, name: &str, group: bool) -> std::result::Result<Option<Conversation>, KeyStoreError> {
        if group {
            let members = self.store.group(name)?.filter(|members| !members.is_empty());
            return Ok(members.and_then(|members| Conversation::group_chat(name, members).ok()));
        }
        Ok(self.store.contact(name)?.map(|_| Conversation::Direct(name.to_owned())))
    }

    /// Who `typed` means: a name, or @name for only a contact and [name] for only a group.
    fn named(&self, typed: &str) -> std::result::Result<Named, KeyStoreError> {
        let group = typed.strip_prefix('[').and_then(|name| name.strip_suffix(']'));
        let (contact, group) = match (typed.strip_prefix('@'), group) {
            (Some(name), _) => (self.find(name, false)?, None),
            (_, Some(name)) => (None, self.find(name, true)?),
            _ => (self.find(typed, false)?, self.find(typed, true)?),
        };
        Ok(match (contact, group) {
            (Some(_), Some(_)) => Named::Both,
            (Some(chat), None) | (None, Some(chat)) => Named::Chat(chat),
            (None, None) => Named::Nobody,
        })
    }

    fn set_current(&self, conversation: Option<Conversation>) {
        *self.current.lock().unwrap() = conversation;
    }
}

/// What Tab completes. Not /send!, which is only for those who mean it.
pub(super) const COMMANDS: [&str; 16] = [
    "/to",
    "/msg",
    "/send",
    "/clear",
    "/lock",
    "/offline",
    "/online",
    "/invite",
    "/add",
    "/verify",
    "/remove",
    "/newgroup",
    "/groupadd",
    "/contacts",
    "/help",
    "/quit",
];

impl ChatList for ChatState {
    fn prompt(&self) -> String {
        match &*self.current.lock().unwrap() {
            None => "> ".into(),
            Some(c) if c.group().is_some() => format!("to [{c}]> "),
            Some(c) => format!("to {c}> "),
        }
    }

    fn current(&self) -> Option<Conversation> {
        self.current.lock().unwrap().clone()
    }

    /// Every chat there is: each contact, then each group. Empty if the store cannot be trusted.
    fn conversations(&self) -> Vec<Conversation> {
        let (Ok(contacts), Ok(groups)) = (self.store.contacts(), self.store.groups()) else { return vec![] };
        contacts
            .into_keys()
            .map(Conversation::Direct)
            .chain(groups.into_iter().filter_map(|(name, members)| Conversation::group_chat(&name, members).ok()))
            .collect()
    }

    /// Talk to `conversation` from now on (None: nobody), as it is now in your store.
    fn open(&self, conversation: Option<Conversation>) {
        let conversation = conversation.and_then(|c| self.find(c.name(), c.group().is_some()).ok().flatten());
        self.set_current(conversation);
    }

    fn completions(&self) -> (Vec<String>, Vec<String>, Vec<String>) {
        let contacts = self.store.contacts().map(|c| c.into_keys().collect()).unwrap_or_default();
        let groups = self.store.groups().map(|g| g.into_keys().collect()).unwrap_or_default();
        (COMMANDS.iter().map(|c| c.to_string()).collect(), contacts, groups)
    }

    fn online(&self, name: &str) -> Option<bool> {
        self.linked.as_ref().map(|linked| linked.borrow().contains(name))
    }

    fn key(&self, name: Option<&str>) -> Option<PublicIdentity> {
        let snapshot = self.store.snapshot().ok()?;
        name.map_or(Some(snapshot.public_key), |name| snapshot.member(name))
    }

    fn invite(&self) -> Option<String> {
        Some(self.store.invite().ok()?.encode())
    }
}

pub const HELP: &str = "  Talking
  /to <contact|group>          talk to someone; then just type your messages
  /msg <contact|group> <text>  send one message elsewhere, staying where you are
  /send [<name>] <file>        send a JPEG, PNG or WebP photo, to the current chat
                               or to <name>, without its place, camera and name
  /send! [<name>] <file>       send any file; what can't be cleaned goes as it is,
                               with all it says about you
  /clear                       forget this chat's messages here; /clear all: every
                               chat's. Your friends keep theirs
  /lock                        hide the chats until you type your passphrase
  /offline                     appear offline: only those you write to from then on
                               see you. /online shows you to all again
  Friends
  /invite                      show your invite code, to send to friends
  /add <invite code>           add a friend from their invite code
  /verify <contact>            show safety numbers to compare in person
  /remove <contact>            forget a contact
  /newgroup <name> <contacts>  make a group of contacts
  /groupadd <group> <contact>  add a contact to a group
  /contacts                    list contacts and groups
  /help                        show this help
  /quit                        leave";

/// A path as typed, or as a terminal pastes a file dropped into it: maybe
/// quoted, or with its spaces escaped, maybe starting with ~.
pub fn typed_path(text: &str) -> PathBuf {
    let text = text.trim();
    let bytes = text.as_bytes();
    let text = if text.len() > 1 && bytes[0] == bytes[text.len() - 1] && (bytes[0] == b'\'' || bytes[0] == b'"') {
        text[1..text.len() - 1].to_owned()
    } else {
        text.replace("\\ ", " ")
    };
    match text.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') || rest.starts_with('\\') => {
            PathBuf::from(format!("{}{rest}", user_home().display()))
        }
        _ => PathBuf::from(text),
    }
}

/// What you say, on its way.
#[derive(Clone)]
enum Words {
    Typed(String),
    /// The message with this number, which the screen keeps encrypted until the moment it can be sent.
    Kept(u32),
}

/// What came of it: your own line, or why it was not sent.
type Sent = std::result::Result<Line, String>;

/// How to send, and to whom.
struct Way {
    client: Arc<dyn Messenger>,
    screen: Arc<dyn Screen>,
    clock: fn() -> String,
    conversation: Conversation,
}

impl Way {
    /// None if the message is gone.
    async fn deliver(&self, words: &Words) -> Option<Sent> {
        let conversation = &self.conversation;
        match words {
            Words::Typed(text) => Some(self.sent(text, self.client.send(conversation, text).await)),
            Words::Kept(number) => loop {
                if !self.screen.ready(*number).await {
                    return None;
                }
                self.client.reach(conversation).await;
                // (else Chatty has locked meanwhile)
                if let Some(text) = self.screen.message(*number) {
                    return Some(self.sent(&text, self.client.send_now(conversation, &text).await));
                }
            },
        }
    }

    fn sent(&self, text: &str, result: std::result::Result<(), ClientError>) -> Sent {
        result.map_err(|e| format!("not sent: {e}"))?;
        let conversation = &self.conversation;
        let mut parts = vec![(Style::Time, format!("[{}] ", (self.clock)()))];
        if conversation.group().is_some() {
            parts.push((Style::Group, format!("[{conversation}] ")));
        }
        parts.push((Style::Own, "you".into()));
        parts.push((Style::Plain, format!(": {text}")));
        Ok(Line::new(parts).in_chat(chat_key(conversation.name(), conversation.group().is_some()), false))
    }
}

/// Opens your store anew, beside the one in use.
pub(super) type Stores = Arc<dyn Fn() -> Arc<KeyStore> + Send + Sync>;

/// A change to your store that you asked for.
pub(super) type Change = Arc<dyn Fn(&KeyStore) -> std::result::Result<(), KeyStoreError> + Send + Sync>;

/// What came of one. Unless it is done, all is as it was.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Changed {
    Done,
    /// This is why.
    Refused(String),
    /// You left the page for your passphrase, or Chatty locked meanwhile.
    NotTyped,
    /// This screen has no such page.
    CannotAsk,
}

impl Changed {
    /// Why it is not done, for who typed a command. `command` does the same in a terminal.
    fn why_not(self, command: &str) -> Option<String> {
        match self {
            Changed::Done => None,
            Changed::Refused(why) => Some(why),
            Changed::NotTyped => Some("your passphrase was not typed".into()),
            Changed::CannotAsk => Some(format!("this needs your passphrase: use '{command}' in a terminal")),
        }
    }
}

/// What an invite code is to you.
pub(super) enum Invited {
    Yourself,
    New,
    /// A contact, with the key you know.
    Known,
    /// The name of a contact, with another key.
    OtherKey,
}

/// Turns typed lines into actions. Kept apart from networking so it is testable.
///
/// `ask` says whether the screen can ask questions (yes or no) for the
/// commands that need one, such as /add; without it they say how to do it in a
/// terminal instead. `echo` shows what you send as a line of its own, for the
/// app, where what you typed is not left on the screen.
pub struct ChatShell {
    client: Arc<dyn Messenger>,
    pub state: Arc<ChatState>,
    pub(super) screen: Arc<dyn Screen>,
    pub max_file_size: u64,
    ask: bool,
    echo: bool,
    /// The app: Enter on an empty line opens a menu of all you can do.
    menu: bool,
    /// Chatty's own window, which has buttons: nothing that is said names a command.
    pub(super) window: bool,
    clock: fn() -> String,
    /// Files being sent, in the background.
    transfers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// The last message to each chat that waits for a connection: the next one goes after it.
    waiting: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,
    presence: Option<Arc<dyn Appear>>,
    /// Opens the files that you send, and cleans photos.
    prepares: Arc<dyn Prepares>,
    /// A store of its own, for a change that your passphrase is asked for.
    pub(super) stores: Stores,
    /// What only the launcher can do. None: there is none.
    pub(super) launches: Option<Arc<dyn Launches>>,
    /// Has this chat do what the settings of Chatty Guard in your store say now.
    pub(super) follow_guard: fn(&KeyStore),
    /// A recovery code that is on the screen, and doesn't count yet.
    pub(super) code: Mutex<Option<PendingCode>>,
    /// How often Chatty has locked: a code that was being made meanwhile is not kept.
    pub(super) locked: AtomicU32,
    /// Who has it sends, or turns the switch for friends: a message that you wrote after turning it waits for that.
    pub(super) turn: tokio::sync::Mutex<()>,
    /// Why whatever is being sent, or waits for that, is to stop.
    stopping: Mutex<watch::Sender<Option<&'static str>>>,
}

impl ChatShell {
    pub fn new(client: Arc<dyn Messenger>, state: Arc<ChatState>, screen: Arc<dyn Screen>, max_file_size: u64) -> ChatShell {
        let home = state.store.home.clone();
        ChatShell {
            client,
            state,
            screen,
            max_file_size,
            ask: true,
            echo: false,
            menu: false,
            window: false,
            clock,
            transfers: Mutex::default(),
            waiting: Mutex::default(),
            presence: None,
            prepares: Arc::new(PreparesHere),
            stores: Arc::new(move || Arc::new(KeyStore::new(&home))),
            launches: None,
            follow_guard: |_| {},
            code: Mutex::default(),
            locked: AtomicU32::new(0),
            turn: tokio::sync::Mutex::default(),
            stopping: Mutex::new(watch::channel(None).0),
        }
    }

    /// Where a store of its own comes from, for a change that your passphrase is asked for.
    pub fn with_stores(mut self, stores: impl Fn() -> Arc<KeyStore> + Send + Sync + 'static) -> ChatShell {
        self.stores = Arc::new(stores);
        self
    }

    pub fn for_app(mut self, app: bool) -> ChatShell {
        self.echo = app;
        self.menu = app;
        self
    }

    /// For Chatty's own window, if this is it.
    pub fn for_window(mut self, window: bool) -> ChatShell {
        self.window = window;
        self
    }

    pub fn with_launcher(mut self, launches: Option<Arc<dyn Launches>>) -> ChatShell {
        self.launches = launches;
        self
    }

    /// What has this chat follow the settings of Chatty Guard, once they changed.
    pub fn with_guard(mut self, follow: fn(&KeyStore)) -> ChatShell {
        self.follow_guard = follow;
        self
    }

    /// What /offline and /online change.
    pub fn with_presence(mut self, presence: Arc<dyn Appear>) -> ChatShell {
        self.presence = Some(presence);
        self
    }

    /// Who opens the files that you send: another part of Chatty, where there is one.
    pub fn with_files(mut self, prepares: Arc<dyn Prepares>) -> ChatShell {
        self.prepares = prepares;
        self
    }

    pub fn without_questions(mut self) -> ChatShell {
        self.ask = false;
        self
    }

    pub fn with_clock(mut self, clock: fn() -> String) -> ChatShell {
        self.clock = clock;
        self
    }

    fn out(&self, line: impl Into<Line>) {
        self.screen.show(line.into());
    }

    pub(super) fn say(&self, text: &str) {
        self.screen.show(notice(text));
    }

    pub(super) fn store(&self) -> &KeyStore {
        &self.state.store
    }

    pub fn current(&self) -> Option<Conversation> {
        self.state.current()
    }

    /// Who what you type goes to.
    pub fn prompt(&self) -> String {
        self.state.prompt()
    }

    /// Say who you can talk to; with a single contact, talk to them right away.
    pub fn greet(&self) {
        let (contacts, groups) = match (self.store().contacts(), self.store().groups()) {
            (Ok(c), Ok(g)) => (c.into_keys().collect::<Vec<_>>(), g.into_keys().collect::<Vec<_>>()),
            (Err(e), _) | (_, Err(e)) => return self.say(&format!("cannot use your contact list: {e}")),
        };
        if self.window {
            // (it shows all of that by itself)
            if let [only] = &contacts[..] {
                self.state.set_current(Some(Conversation::Direct(only.clone())));
            }
            return;
        }
        if contacts.is_empty() {
            let how = if self.menu { "from the menu" } else { "with /add <code>" };
            self.say(&format!("no contacts yet. Send your invite code to a friend, and add theirs here {how}. {}", self.more()));
            return self.show_invite();
        }
        let listed: String = groups.iter().map(|g| format!(", [{g}]")).collect();
        self.say(&format!("contacts: {}{listed}", contacts.join(", ")));
        if contacts.len() == 1 {
            self.state.set_current(Some(Conversation::Direct(contacts[0].clone())));
            self.say(&format!("talking to {}: just type. {}", contacts[0], self.more()));
        } else if self.menu {
            self.say(&format!("pick who to talk to on the left (Ctrl-N/Ctrl-P), then just type. {}", self.more()));
        } else {
            self.say(&format!("pick who to talk to with /to <name>, then just type. {}", self.more()));
        }
    }

    /// Where to find everything else.
    fn more(&self) -> &'static str {
        if self.menu {
            "Press Enter on an empty line for the menu: everything else is there"
        } else {
            "/help for commands"
        }
    }

    // --- talking -----------------------------------------------------------------

    /// Process one line. Returns false when the user wants to quit.
    pub async fn handle_line(&self, line: &str) -> bool {
        let line = line.trim();
        if line.is_empty() {
            return true;
        }
        if line.starts_with('/') {
            let (name, rest) = line.split_once(' ').unwrap_or((line, ""));
            let rest = rest.trim();
            let result = match name.to_lowercase().as_str() {
                "/to" => self.to(rest).map(|()| true),
                "/msg" => self.msg(rest).await.map(|()| true),
                "/send" => self.send_file(rest, false).map(|()| true),
                "/send!" => self.send_file(rest, true).map(|()| true),
                "/clear" => {
                    self.clear(rest);
                    Ok(true)
                }
                "/lock" => {
                    if !self.screen.lock("") {
                        self.say("only Chatty's full window can be locked: /quit is as good here");
                    }
                    Ok(true)
                }
                "/offline" | "/online" => {
                    self.appear(name.eq_ignore_ascii_case("/online")).await;
                    Ok(true)
                }
                "/invite" => {
                    self.show_invite();
                    Ok(true)
                }
                "/add" => self.add(rest).await,
                "/verify" => self.verify(rest).map(|()| true),
                "/remove" => self.remove(rest).await,
                "/newgroup" => self.new_group(rest).await.map(|()| true),
                "/groupadd" => self.group_add(rest).await.map(|()| true),
                "/contacts" => self.contacts().map(|()| true),
                "/help" => {
                    if self.menu {
                        self.out("  No need to remember these: press Enter on an empty line for the menu.");
                    }
                    self.out(HELP);
                    Ok(true)
                }
                "/quit" => Ok(false),
                _ => {
                    self.say("unknown command; type /help");
                    Ok(true)
                }
            };
            return result.unwrap_or_else(|e| {
                // Fail closed: commands read the store before acting, so
                // nothing was sent or changed. The chat itself goes on.
                self.say(&format!("cannot use your contact list: {e}"));
                true
            });
        }
        match self.current() {
            None => self.say("choose who to talk to first: /to <contact|group>  (or use /msg)"),
            Some(conversation) => self.send(&conversation, line).await,
        }
        true
    }

    async fn appear(&self, online: bool) {
        if self.presence.is_some() {
            self.say(if online { "going online..." } else { "going offline..." });
        }
        let said = self.be_reached(online).await.unwrap_or_else(|why| why);
        self.say(&said);
    }

    pub(super) async fn be_reached(&self, online: bool) -> std::result::Result<String, String> {
        let _turn = self.turn.lock().await;
        let presence = self.presence.clone().ok_or("not possible here")?;
        if !online {
            // First: what still waits for a connection would make one afterwards, and show you to them.
            self.stop("you went offline").await;
        }
        presence.appear(online).await
    }

    /// Send `text`, at once or, if you appear offline and have no connection yet, once there is one.
    async fn send(&self, conversation: &Conversation, text: &str) {
        let (screen, echo) = (self.screen.clone(), self.echo);
        let tell = move |sent: Option<Sent>| match sent {
            Some(Ok(line)) if echo => screen.show(line),
            Some(Err(why)) => screen.show(notice(&why)),
            _ => {}
        };
        self.send_words(conversation, Words::Typed(text.to_owned()), tell).await;
    }

    /// Send the message with this number that the screen keeps. What came of it is heard from the receiver.
    pub(super) async fn send_kept(&self, conversation: &Conversation, number: u32) -> oneshot::Receiver<Option<Sent>> {
        let (tell, heard) = oneshot::channel();
        self.send_words(conversation, Words::Kept(number), |sent| drop(tell.send(sent))).await;
        heard
    }

    /// `tell` hears what came of it, maybe later. None: the message is gone.
    async fn send_words(&self, conversation: &Conversation, words: Words, tell: impl FnOnce(Option<Sent>) + Send + 'static) {
        let chat = chat_key(conversation.name(), conversation.group().is_some());
        let way = Way { client: self.client.clone(), screen: self.screen.clone(), clock: self.clock, conversation: conversation.clone() };
        let before = self.waiting.lock().unwrap().remove(&chat).filter(|before| !before.is_finished());
        let to_dial = self.client.to_dial(conversation);
        if before.is_none() && to_dial.is_empty() {
            return tell(way.deliver(&words).await);
        }
        if before.is_none() {
            self.say(&format!(
                "connecting to {} first: they will see you. It can take a minute, and you can go on chatting",
                to_dial.join(", ")
            ));
        }
        let (mut stopping, called_off) = (self.stopping(), self.stopping());
        let sending = tokio::spawn(async move {
            let sending = async {
                if let Some(before) = before {
                    let _ = before.await;
                }
                if called_off.borrow().is_some() {
                    return std::future::pending().await; // the one before ended for that: this one must not begin
                }
                way.deliver(&words).await
            };
            let sent = tokio::select! {
                biased;
                sent = sending => sent,
                why = reason(&mut stopping) => Some(Err(format!("not sent to {}: {why}", way.conversation))),
            };
            tell(sent);
        });
        self.waiting.lock().unwrap().insert(chat, sending);
    }

    fn clear(&self, rest: &str) {
        let what = match rest {
            "" => Clear::Chat(self.current().map(|chat| chat_key(chat.name(), chat.group().is_some()))),
            "all" => Clear::All,
            _ => return self.say("usage: /clear, or /clear all"),
        };
        if !self.screen.clear(what) {
            self.say("only Chatty's full window can be cleared: what is printed here stays in your terminal");
        }
    }

    fn to(&self, rest: &str) -> std::result::Result<(), KeyStoreError> {
        if rest.is_empty() {
            self.say("usage: /to <contact|group>");
            return Ok(());
        }
        match self.state.named(rest)? {
            Named::Nobody => self.say(&format!("unknown contact or group '{rest}'")),
            Named::Both => self.say(&which(rest)),
            Named::Chat(conversation) => {
                self.say(&format!("now talking to {conversation}"));
                self.state.set_current(Some(conversation));
            }
        }
        Ok(())
    }

    async fn msg(&self, rest: &str) -> std::result::Result<(), KeyStoreError> {
        let (name, text) = rest.split_once(' ').unwrap_or((rest, ""));
        if name.is_empty() || text.trim().is_empty() {
            self.say("usage: /msg <contact|group> <text>");
            return Ok(());
        }
        match self.state.named(name)? {
            Named::Nobody => self.say(&format!("unknown contact or group '{name}'")),
            Named::Both => self.say(&format!("not sent: {}", which(name))),
            Named::Chat(conversation) => self.send(&conversation, text.trim()).await,
        }
        Ok(())
    }

    /// A photo is cleaned first; any other file is sent only if you `insist`.
    fn send_file(&self, rest: &str, insist: bool) -> std::result::Result<(), KeyStoreError> {
        if rest.is_empty() {
            let send = if insist { "/send!" } else { "/send" };
            self.say(&format!("usage: {send} <file>, or {send} <contact|group> <file>"));
            return Ok(());
        }
        let (name, path) = rest.split_once(' ').unwrap_or((rest, ""));
        let named = if path.trim().is_empty() { Named::Nobody } else { self.state.named(name)? };
        let (conversation, path) = match named {
            Named::Chat(conversation) => (Some(conversation), path),
            Named::Nobody => (self.current(), rest), // the whole line is the file
            Named::Both => {
                self.say(&format!("not sent: {}", which(name)));
                return Ok(());
            }
        };
        let Some(conversation) = conversation else {
            self.say("choose who to send it to first: /to <contact|group>, or /send <contact|group> <file>");
            return Ok(());
        };
        let outgoing = match self.prepares.for_sending(&typed_path(path), self.max_file_size, insist) {
            Ok(outgoing) => outgoing,
            Err(e) => {
                self.say(&format!("not sent: {e}"));
                return Ok(());
            }
        };
        self.send_prepared(conversation, outgoing);
        Ok(())
    }

    /// A file that you chose in Chatty's own window for `conversation`, and agreed to there. `as_is`: also to what it
    /// says about you, as that can't be taken out.
    pub(super) fn send_chosen(&self, conversation: Option<Conversation>, file: std::result::Result<OutgoingFile, String>, as_is: bool) {
        // (as it is now in your store: a contact may be removed since, and a group have others in it)
        let to = conversation.and_then(|c| self.state.find(c.name(), c.group().is_some()).ok().flatten());
        let refused = match (to, file) {
            (_, Err(why)) => why.split(". To send it as it is").next().unwrap_or_default().to_owned(),
            (None, Ok(_)) => "the chat that you chose it for is gone".into(),
            (Some(_), Ok(file)) if !file.cleaned && !as_is => "what it says about you could not be taken out of it".into(),
            (Some(to), Ok(file)) => return self.send_prepared(to, file),
        };
        self.say(&format!("not sent: {refused}"));
    }

    fn send_prepared(&self, conversation: Conversation, outgoing: OutgoingFile) {
        // You see your own name for it, your friend the one that says nothing.
        let own_name = clean_name(&outgoing.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
        let how = if outgoing.cleaned { "cleaned" } else { "NOT cleaned" };
        self.say(&format!(
            "sending {own_name} ({}) to {conversation}, {how}, as {}; you can go on chatting",
            human_size(outgoing.size),
            outgoing.name
        ));
        let (client, screen, mut stopping) = (self.client.clone(), self.screen.clone(), self.stopping());
        let mut transfers = self.transfers.lock().unwrap();
        transfers.retain(|t| !t.is_finished());
        transfers.push(tokio::spawn(async move {
            let (name, to) = (own_name, conversation.to_string());
            let mut shown = 0; // percent
            let (progress_screen, progress_name, progress_to) = (screen.clone(), name.clone(), to.clone());
            let progress = Box::new(move |part: &FilePart| {
                let percent = 100 * (part.index + 1) / part.count / 25 * 25;
                if shown < percent && percent < 100 {
                    shown = percent;
                    progress_screen.show(notice(&format!("sending {progress_name} to {progress_to}: {percent}%")));
                }
            });
            let sending = client.send_file(conversation, outgoing, progress);
            let said = tokio::select! {
                biased; // a transfer that is done was sent, even as the chat ends
                result = sending => match result {
                    Ok(()) => format!("sent {name} to {to}"),
                    Err(e) => format!("stopped sending {name}: {e}"),
                },
                why = reason(&mut stopping) => format!("stopped sending {name}: {why}"),
            };
            screen.show(notice(&said));
        }));
    }

    /// Stop sending files, and what waits for a connection.
    pub async fn close(&self) {
        self.drop_code().await;
        self.stop("the chat ended").await;
    }

    pub(super) async fn stop(&self, why: &'static str) {
        // (what comes next is not meant)
        let stopping = std::mem::replace(&mut *self.stopping.lock().unwrap(), watch::channel(None).0);
        let _ = stopping.send(Some(why));
        let waiting: Vec<_> = self.waiting.lock().unwrap().drain().map(|(_, waiting)| waiting).collect();
        let transfers = std::mem::take(&mut *self.transfers.lock().unwrap());
        for task in waiting.into_iter().chain(transfers) {
            let _ = task.await;
        }
    }

    fn stopping(&self) -> watch::Receiver<Option<&'static str>> {
        self.stopping.lock().unwrap().subscribe()
    }

    fn verify(&self, rest: &str) -> std::result::Result<(), KeyStoreError> {
        if rest.is_empty() {
            self.say("usage: /verify <contact>");
            return Ok(());
        }
        let (key, own) = (self.store().contact(rest)?, self.store().public_key()?);
        let Some(key) = key else {
            self.say(&format!("unknown contact '{rest}'"));
            return Ok(());
        };
        self.out(format!("  {rest}'s safety number:  {}", key.fingerprint()));
        self.out(format!("  your safety number:     {}", own.fingerprint()));
        self.out("  Compare both with them in person or on a call. If they differ, stop using this contact.");
        Ok(())
    }

    fn contacts(&self) -> std::result::Result<(), KeyStoreError> {
        let (contacts, groups) = (self.store().contacts()?, self.store().groups()?);
        if contacts.is_empty() {
            self.say("no contacts yet: add a friend with /add <their invite code>");
        }
        for (name, key) in contacts {
            let online = match self.state.online(&name) {
                Some(true) => "  online",
                Some(false) => "  offline",
                None => "",
            };
            self.out(format!("  {name:<16} {}{online}", key.fingerprint()));
        }
        for (name, members) in groups {
            self.out(format!("  [{name}] {}", members.join(", ")));
        }
        Ok(())
    }

    // --- friends -------------------------------------------------------------------

    fn show_invite(&self) {
        let shown = (|| -> std::result::Result<_, KeyStoreError> {
            let invite = self.store().invite()?;
            Ok((invite.encode(), invite.key.fingerprint()))
        })();
        match shown {
            Err(e) => self.say(&format!("cannot use your contact list: {e}")),
            Ok((code, fingerprint)) => {
                self.say("your invite code (not secret; send it to friends, they add it with /add, and you add theirs):");
                self.out(code);
                self.say(&format!("your safety number, to compare with theirs on a call or in person: {fingerprint}"));
            }
        }
    }

    /// Change your store. Your identity key signs that, and is not in memory while you chat: so your passphrase is asked
    /// for, with `why`. What it opens signs this change and nothing else, and is wiped again.
    pub(super) async fn change(&self, why: &str, change: Change) -> std::result::Result<Changed, KeyStoreError> {
        // All but the signature is looked at first, so that you are not asked in vain.
        match change(self.store()) {
            Ok(()) => return Ok(Changed::Done),
            Err(e) if !e.is_locked() => return Ok(Changed::Refused(e.to_string())),
            Err(_) => {}
        }
        let came = Arc::new(Mutex::new(None));
        let (stores, told) = (self.stores.clone(), came.clone());
        let check = opens_for(
            move || stores(),
            self.store().public_key()?,
            move |store, _| {
                *told.lock().unwrap() = Some(change(store)); // (a change that is refused is no wrong passphrase)
                Ok(())
            },
        );
        match self.screen.passphrase_for(why.to_owned(), check).await {
            None => return Ok(Changed::CannotAsk),
            Some(false) => return Ok(Changed::NotTyped),
            Some(true) => {}
        }
        let came = came.lock().unwrap().take();
        Ok(match came {
            Some(Ok(())) => Changed::Done,
            Some(Err(e)) => Changed::Refused(e.to_string()),
            None => Changed::Refused("your store was not opened".into()),
        })
    }

    /// Ask a yes/no question; None when you left the chat instead of answering.
    async fn yes(&self, question: &str) -> Option<bool> {
        self.screen.asking(question);
        self.say(question);
        let answer = self.screen.read_line(YES_OR_NO.into()).await?;
        Some(["y", "yes"].contains(&answer.trim().to_lowercase().as_str()))
    }

    fn needs_terminal(&self, command: &str) -> bool {
        // (only the app has a page for your passphrase)
        let why = match () {
            () if !self.ask => "this chat cannot ask you questions",
            () if !self.menu && !self.store().has_private_key() => "this needs your passphrase",
            () => return false,
        };
        self.say(&format!("{why}: use '{command}' in a terminal"));
        true
    }

    /// Returns Ok(false) when you left the chat instead of answering.
    async fn add(&self, rest: &str) -> std::result::Result<bool, KeyStoreError> {
        if rest.is_empty() {
            self.say("usage: /add <invite code>   (the chatty3.... line a friend sent you)");
            return Ok(true);
        }
        let invite = match Invite::decode(rest) {
            Ok(invite) => invite,
            Err(e) => {
                self.say(&format!("not added: {e}"));
                return Ok(true);
            }
        };
        match self.invited(&invite)? {
            Invited::Yourself => self.say("not added: that is your own invite code. Send it to friends, and add theirs"),
            Invited::Known => {
                self.say(&format!("{0} is a contact already. /to {0} to talk", invite.username));
                self.note_address(&invite).await?;
            }
            Invited::OtherKey => self.say(&format!(
                "not added: {0} is already stored with a DIFFERENT key. If you have verified the new one with them, \
                 /remove {0} first, then add it",
                invite.username
            )),
            Invited::New => return Ok(self.verify_and_add(&invite).await?.is_some()),
        }
        Ok(true)
    }

    pub(super) fn invited(&self, invite: &Invite) -> std::result::Result<Invited, KeyStoreError> {
        let own = self.store().snapshot()?;
        Ok(match own.contacts.get(&invite.username) {
            _ if invite.username == own.username || invite.key == own.public_key => Invited::Yourself,
            None => Invited::New,
            Some(key) if *key == invite.key => Invited::Known,
            Some(_) => Invited::OtherKey,
        })
    }

    /// Save the address in a contact's invite, and the key they find yours with, if you have
    /// none; else say if it is new (replacing one asks, which `chatty add` in a terminal does).
    async fn note_address(&self, invite: &Invite) -> std::result::Result<(), KeyStoreError> {
        let name = &invite.username;
        if replaces(self.store(), invite)? {
            self.say(&format!(
                "{name} has a new address, {}; you keep the one you had. If {name} set up Chatty again, add their code again in a \
                 terminal: chatty add <code>",
                describe_relay(&invite.inbox)
            ));
        } else if !self.store().snapshot()?.clients.contains_key(name) {
            match self.save_address(invite, |_| true).await?.why_not("chatty add <code>") {
                None => self.say(&self.address_saved(name)),
                Some(e) => self.say(&format!("{name}'s address is not saved: {e}")),
            }
        }
        Ok(())
    }

    /// Take the address in a contact's invite, if their key is still that one, and the address you have for them now is `still` right.
    pub(super) async fn save_address(
        &self,
        invite: &Invite,
        still: impl Fn(Option<&Relay>) -> bool + Send + Sync + 'static,
    ) -> std::result::Result<Changed, KeyStoreError> {
        let (theirs, key) = (invite.username.clone(), invite.key);
        let (inbox, client) = (invite.inbox.clone(), invite.client);
        let change = move |store: &KeyStore| {
            if store.contact(&theirs)? != Some(key) {
                return Err(KeyStoreError::refused(format!("{theirs} is no contact any more")));
            }
            if !still(store.inbox(&theirs)?.as_ref()) {
                return Err(KeyStoreError::refused("the address that you had changed in the meantime: look at the code again"));
            }
            store.set_address(&theirs, inbox.clone(), client)
        };
        self.change(&format!("Your passphrase, to save {}'s address.", invite.username), Arc::new(change)).await
    }

    pub(super) fn address_saved(&self, name: &str) -> String {
        let how = if self.window { "" } else { " (/invite)" };
        format!(
            "saved {name}'s address. {name} needs your invite code too, if they do not have it yet{how}: you find each \
             other only once both have added the other. Tor starts again for it, so other friends go offline for a minute or so"
        )
    }

    /// Compare safety numbers with whose invite it is, then add them, with their address. Some(true)
    /// if added, None if you left the chat instead of answering, else Some(false)
    /// (and you are told why).
    async fn verify_and_add(&self, invite: &Invite) -> std::result::Result<Option<bool>, KeyStoreError> {
        let (name, key) = (invite.username.as_str(), invite.key);
        if self.needs_terminal("chatty add <code>") {
            return Ok(Some(false));
        }
        let theirs = format!("{name}'s safety number:");
        self.say(&format!("{theirs} {}", key.fingerprint()));
        self.say(&format!(
            "{:<width$} {}",
            "your safety number:",
            self.store().public_key()?.fingerprint(),
            width = theirs.chars().count()
        ));
        self.say(&format!("Call {name} (or meet) and read both numbers aloud. If someone is posing as {name}, they will not match."));
        match self.yes(&format!("Do they match what {name} reads to you? (yes/no)")).await {
            None => return Ok(None),
            Some(false) => {
                self.say(&format!("{name} not added"));
                return Ok(Some(false));
            }
            Some(true) => {}
        }
        if let Some(e) = self.add_compared(invite).await?.why_not("chatty add <code>") {
            self.say(&format!("{name} not added: {e}"));
            return Ok(Some(false));
        }
        if self.current().is_none() {
            // talking to nobody yet: talk to them (and say so there)
            self.state.open(Some(Conversation::Direct(name.to_owned())));
            self.say(&format!("added {name}"));
            self.say(&format!("talking to {name}: just type"));
        } else {
            self.say(&format!("added {name}; talk to them with /to {name}"));
        }
        self.say(&self.address_saved(name));
        Ok(Some(true))
    }

    /// Add who sent this invite, and their address. You compared the numbers, and they are the same.
    pub(super) async fn add_compared(&self, invite: &Invite) -> std::result::Result<Changed, KeyStoreError> {
        let (theirs, key, inbox, client) = (invite.username.clone(), invite.key, invite.inbox.clone(), invite.client);
        let why = format!("Your passphrase, to add {theirs}. Their safety number: {}", key.fingerprint());
        let change = move |store: &KeyStore| {
            store.add_contact(&theirs, key)?;
            // Both, or neither: you confirmed one thing.
            store.set_address(&theirs, inbox.clone(), client).inspect_err(|_| {
                let _ = store.remove_contact(&theirs);
            })
        };
        self.change(&why, Arc::new(change)).await
    }

    async fn remove(&self, rest: &str) -> std::result::Result<bool, KeyStoreError> {
        if rest.is_empty() {
            self.say("usage: /remove <contact>");
            return Ok(true);
        }
        let Some(key) = self.store().contact(rest)? else {
            self.say(&format!("unknown contact '{rest}'"));
            return Ok(true);
        };
        if self.needs_terminal(&format!("chatty remove-contact {rest}")) {
            return Ok(true);
        }
        let question =
            format!("Remove {rest}? Nothing more is sent to or accepted from them, and they can no longer connect to you. (yes/no)");
        match self.yes(&question).await {
            None => return Ok(false),
            Some(false) => {
                self.say(&format!("kept {rest}"));
                return Ok(true);
            }
            Some(true) => {}
        }
        match self.remove_known(rest, key).await?.why_not(&format!("chatty remove-contact {rest}")) {
            Some(e) => self.say(&format!("kept {rest}: {e}")),
            None => self.say(&removed(rest)),
        }
        Ok(true)
    }

    /// Remove the contact called `rest`, if that is still the one with this key.
    pub(super) async fn remove_known(&self, rest: &str, key: PublicIdentity) -> std::result::Result<Changed, KeyStoreError> {
        let name = rest.to_owned();
        let change = move |store: &KeyStore| {
            if store.contact(&name)? != Some(key) {
                return Err(KeyStoreError::refused(format!("{name} is not the contact any more that you were asked about")));
            }
            store.remove_contact(&name)
        };
        let changed = self.change(&format!("Your passphrase, to remove {rest}."), Arc::new(change)).await?;
        if changed == Changed::Done {
            if let Some(current) = self.current().filter(|c| c.recipients().iter().any(|r| r == rest)) {
                self.state.open(current.group().is_some().then_some(current));
            }
        }
        Ok(changed)
    }

    async fn new_group(&self, rest: &str) -> std::result::Result<(), KeyStoreError> {
        let mut words = rest.split_whitespace();
        let name = words.next().unwrap_or("");
        let members: Vec<String> = words.map(str::to_owned).collect();
        if members.is_empty() {
            self.say("usage: /newgroup <name> <contact> [<contact>...]");
            return Ok(());
        }
        let command = format!("chatty group create {name} {}", members.join(" "));
        if let Some(e) = self.make_group(name, &members).await?.why_not(&command) {
            self.say(&format!("no group made: {e}"));
            return Ok(());
        }
        self.say(&format!(
            "made group {name}: {}. Each of them should make the same group, or your messages show as (unconfirmed) to them. /to {name} to talk",
            members.join(", ")
        ));
        Ok(())
    }

    pub(super) async fn make_group(&self, name: &str, members: &[String]) -> std::result::Result<Changed, KeyStoreError> {
        let why = format!("Your passphrase, to make the group {name}: {}.", members.join(", "));
        let (group, them) = (name.to_owned(), members.to_vec());
        self.change(&why, Arc::new(move |store| store.create_group(&group, &them))).await
    }

    async fn group_add(&self, rest: &str) -> std::result::Result<(), KeyStoreError> {
        let (name, member) = rest.split_once(' ').unwrap_or((rest, ""));
        let member = member.trim();
        if name.is_empty() || member.is_empty() {
            self.say("usage: /groupadd <group> <contact>");
            return Ok(());
        }
        match self.grow_group(name, member).await?.why_not(&format!("chatty group add {name} {member}")) {
            Some(e) => self.say(&format!("not added: {e}")),
            None => self.say(&format!("added {member} to {name}")),
        }
        Ok(())
    }

    pub(super) async fn grow_group(&self, name: &str, member: &str) -> std::result::Result<Changed, KeyStoreError> {
        let (group, them) = (name.to_owned(), member.to_owned());
        let change = move |store: &KeyStore| store.add_group_member(&group, &them);
        let changed = self.change(&format!("Your passphrase, to add {member} to {name}."), Arc::new(change)).await?;
        if changed == Changed::Done {
            if let Some(current) = self.current().filter(|c| c.group() == Some(name)) {
                self.state.open(Some(current)); // send to the new member too
            }
        }
        Ok(changed)
    }
}

pub(super) fn removed(name: &str) -> String {
    format!("removed {name}. Tor starts again so that they no longer find you: other friends go offline for a minute or so")
}

/// Wait until sending is to stop: why.
async fn reason(stopping: &mut watch::Receiver<Option<&'static str>>) -> &'static str {
    let why = stopping.wait_for(Option::is_some).await;
    why.ok().and_then(|why| *why).unwrap_or("the chat ended")
}
