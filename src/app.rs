// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The chat app: a full-screen window for a person at a terminal.
//!
//! ```text
//!   (o)  Home          bob  ● online
//!        connected                                              ((
//! ▌ (o)  bob           bob 20:14                              ((  O
//! ▌      online        pizza at 8?                           ( (O   ))
//!   (o)  carol                         you 20:15              ((  O  ))
//!        2 new                     see you there                ((  ))
//!   (8)  #friends
//!        1 online      [ write to bob                   ]
//!                      F1 menu   ↑ ↓ friends   PgUp read back   Ctrl-Q quit
//! ```
//!
//! On the left, the chats: Home (your invite code, and every notice), each
//! contact and each group, with the ring of their key (see `rings`) and the
//! number of messages you have not seen. Then the chat you have open, and, in
//! a wide window, your ring linked with your friend's. A smaller window, or a
//! terminal with fewer colours, has the same without the rings. F1, or Enter
//! on an empty line, opens the menu:
//! all Chatty does, picked with the arrow keys, so there are no commands to
//! remember (each choice runs a chat command, so it is checked exactly as typed
//! ones are). A yes-or-no question offers its two answers the same way, "No"
//! first. Each chat keeps its own lines and what you have half written to it, in
//! memory only: like the rest of Chatty, nothing you read or write is saved to
//! disk. `private` covers and locks the window, and forgets what you have read.
//!
//! It is a `Screen`, so the chat itself (`cli::ChatShell`) is the same as on
//! the simple screens: what you type is handed to it line by line, and what it
//! and your friends have to say is shown with `show`. The app only adds where
//! each line goes, the list of chats, and the keys to move between them.
//!
//! Security is as on the other screens: what a friend writes is plain text
//! (control characters were refused already), and only Chatty's own
//! formatting has colours. The mouse clicks and scrolls here; to select text,
//! hold Shift while you drag, which leaves it to your terminal.

mod acts;
mod kept;
mod own;
mod private;
mod waiting;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Style as Look};
use ratatui::text::{Line as Row, Span};
use secret_input::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use tokio::sync::{mpsc, watch, Notify};
use unicode_width::UnicodeWidthChar;
use zeroize::Zeroizing;

use crate::chats::Conversation;
use crate::crypto::{Identity, PublicIdentity};
use crate::keystore::Protection;
use crate::look::{
    bold, color, columns, finish, ink, mix, tail, wrap_words, Ability, Canvas, Depth, ALARM, ASH, BONE, FIELD, HOVER, INK, LIME, PANEL,
    VIOLET,
};
use crate::motion::{self, Glide, Melt, FRAME, QUICK};
use crate::rings::{cast, seal, seed, Gallery, Moving, Place, Scene, SEAL};
use crate::screen::{chat_key, notice, BoxFuture, Clear, Line, Screen, Style, YES_OR_NO};
use crate::seal::{Seal, SealError};
use crate::window::{self, gather, Question, Window};
use kept::{Input, Kept, Said};
use private::{Door, Habits, Panic, Trying};
use waiting::Waiting;

pub use acts::{Act, Away, Came, Choice, Compare, Guard, Settings, Wish};
pub use private::{Answer, Check, Erase};

pub const HOME: &str = "Home";
/// The state of the connection while you appear offline (see [`ChatApp::set_connection`]).
pub const HIDDEN: &str = "appear offline";
/// And while friends can reach you.
pub const CONNECTED: &str = "connected";
/// Per chat: the oldest go first (memory only, never on disk).
pub const KEEP_LINES: usize = 2000;
/// How often the list of chats is read again (changes made in another terminal).
pub const REFRESH: Duration = Duration::from_secs(3);
/// How long the terminal's reader waits before it looks whether the chat has ended,
const READ: Duration = Duration::from_millis(100);
/// and where it is woken for that.
#[cfg(unix)]
const READ_AGAIN: Duration = Duration::from_secs(2);

const MENU_KEY: &str = "F1 menu";
const KEYS: &str = "   ↑ ↓ friends   PgUp read back   Ctrl-L lock   Ctrl-Q quit";
/// The longest line you can type or paste, in characters: well over what a
/// message or an invite code can be (longer ones are refused when sent).
pub const MAX_INPUT: usize = 64 * 1024;
const MENU_KEYS: &str = "↑ ↓ choose   Enter pick   Esc close";
/// How fast a new message appears (see `motion::Glide`).
const ARRIVING: f32 = 18.0;
/// Before each row of what a friend wrote.
const THEIRS: &str = "│ ";
/// Rows a turn of the mouse wheel goes.
const WHEEL: isize = 3;

/// What the app needs from the chat (`cli::ChatShell`): the chats there are,
/// which one is open, and opening another.
pub trait ChatList: Send + Sync {
    /// Who what you type goes to, as the prompt says it.
    fn prompt(&self) -> String;
    /// Where the line that is handled next goes.
    fn current(&self) -> Option<Conversation>;
    fn conversations(&self) -> Vec<Conversation>;
    fn open(&self, conversation: Option<Conversation>);
    /// Commands, contacts and groups, for Tab.
    fn completions(&self) -> (Vec<String>, Vec<String>, Vec<String>);
    /// Whether a contact is online, where that is known.
    fn online(&self, name: &str) -> Option<bool>;
    /// The key of a contact, or (None) yours: their rings are drawn from it.
    fn key(&self, name: Option<&str>) -> Option<PublicIdentity>;
    /// Your invite code.
    fn invite(&self) -> Option<String>;
}

/// What you do in the window that the chat has to know, handled in the order you do it.
enum Typed {
    Line(String),
    /// You opened another chat (None: Home): what you type from now on goes
    /// there, but not what you typed before, even if it still waits.
    Opened(Option<Conversation>),
    /// A button of Chatty's own window: the number of what it asks for (see [`waiting`]), and for its answer.
    Do(u32),
    Leave,
}

type Typing = mpsc::UnboundedSender<Typed>;

fn key_of(conversation: Option<&Conversation>) -> Option<String> {
    conversation.map(|c| chat_key(c.name(), c.group().is_some()))
}

fn label(conversation: Option<&Conversation>) -> String {
    match conversation {
        None => HOME.to_owned(),
        Some(c) if c.group().is_some() => format!("#{}", c.name()),
        Some(c) => c.name().to_owned(),
    }
}

/// What picking a line of a menu does.
#[derive(Clone, Debug)]
enum Action {
    /// Run a chat command, as if typed (and so checked as typed ones are).
    Run(String),
    /// A choice that needs one thing typed or pasted: the command is started for you.
    Fill(String, String),
    Select(Option<Conversation>),
    Open(Menu),
    /// Put your invite code on the clipboard.
    CopyInvite,
    Lock,
    /// Ask for the word that erases your keys.
    Erase,
    Quit,
}

/// What a menu is about.
#[derive(Clone, Debug)]
enum Title {
    Own(String),
    /// A question, which may name what is in a chat.
    Asked(Said),
}

impl Title {
    fn text(&self, seal: &Seal) -> String {
        match self {
            Title::Own(text) => text.clone(),
            Title::Asked(said) => said.text(seal),
        }
    }
}

/// A list to pick from: each choice is a label, and what picking it does.
#[derive(Clone, Debug)]
struct Menu {
    title: Title,
    choices: Vec<(String, Action)>,
    chosen: usize,
}

impl Menu {
    fn new(title: &str, choices: Vec<(String, Action)>) -> Menu {
        Menu { title: Title::Own(title.to_owned()), choices, chosen: 0 }
    }
}

fn pick_contact(title: &str, contacts: &[Conversation], command: &str) -> Action {
    if contacts.is_empty() {
        return Action::Open(Menu::new(title, vec![("(nobody to choose: they are all in it already)".into(), Action::Run(String::new()))]));
    }
    Action::Open(Menu::new(title, contacts.iter().map(|c| (c.name().to_owned(), Action::Run(format!("{command} {}", c.name())))).collect()))
}

/// Something in the window to click.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Spot {
    /// A chat, by its place in the list.
    Chat(usize),
    /// A choice of the menu.
    Choice(usize),
    /// The menu itself, between its choices.
    Panel,
    /// The box you type in.
    Typing,
    /// "F1 menu".
    Menu,
}

/// How the window moves.
#[derive(Default)]
struct Motion {
    still: bool,
    /// The bar beside the open chat, in pixels from the top.
    marker: Option<Glide>,
    /// The light on the menu's choices, counted in choices.
    light: Option<Glide>,
    /// Rows below the window: 0 with the newest at the bottom.
    below: Option<Glide>,
    /// How far the newest lines have appeared, and how many they are.
    arrived: Option<(Glide, usize)>,
    rings: Moving,
    /// The open chat and the menu as they were, melting away.
    page: Option<Melt>,
    menu: Option<Melt>,
}

impl Motion {
    fn step(&mut self, dt: f32) -> bool {
        let glides = [&mut self.marker, &mut self.light, &mut self.below].into_iter().flatten();
        let mut moving = glides.fold(false, |moving, glide| glide.step(dt) | moving);
        if let Some((glide, _)) = &mut self.arrived {
            moving |= glide.step(dt);
            if !glide.moving() {
                self.arrived = None;
            }
        }
        for melt in [&mut self.page, &mut self.menu] {
            if let Some(on) = melt {
                moving = true;
                if !on.step(dt) {
                    *melt = None;
                }
            }
        }
        self.rings.step(dt) | moving
    }
}

/// A light that is at `goal` the first time, and glides there after that.
fn sent(glide: &mut Option<Glide>, goal: f32, still: bool) -> f32 {
    let glide = glide.get_or_insert_with(|| Glide::new(goal, QUICK));
    glide.goal = goal;
    if still {
        glide.rest();
    }
    glide.at
}

struct State {
    /// The pages of Chatty's own window. None: this is a terminal.
    own: Option<own::Own>,
    /// Opens the lines and what you type, until the window locks.
    seal: Seal,
    title: String,
    connection: String,
    chats: Option<Arc<dyn ChatList>>,
    /// The chat you opened, until all that you typed before is handled.
    opened: Option<Option<Conversation>>,
    list: Vec<Conversation>,
    /// None: Home.
    lines: HashMap<Option<String>, Vec<Kept>>,
    /// Chat key -> lines not seen, in the order they came.
    unread: Vec<(String, usize)>,
    /// Rows below the window, while you read back.
    scrolled: usize,
    /// How wide and high the messages were drawn last.
    room: (i32, usize),
    /// The latest security warning, in the status bar until you open another chat.
    warning: Option<Said>,
    prompt: String,
    /// The prompt asks a question (yes or no), rather than who you talk to.
    question: bool,
    menu: Option<Menu>,
    /// The question the next yes-or-no prompt asks (see `Screen::asking`).
    asking: Option<Said>,
    asked: Question,
    /// What you type, in the chat `input_of`, or your answer to a question.
    input: Input,
    input_of: Option<String>,
    /// What is half typed in the other chats (and, while a question is asked, in all of them).
    drafts: HashMap<Option<String>, Input>,
    /// What you typed after an answer, and for which chat, until it can be put with the draft there.
    ahead: Option<(Option<String>, Input)>,
    answering: bool,
    /// What the chat has not taken yet, from Chatty's own window.
    waiting: Waiting,
    /// You leave.
    left: watch::Sender<bool>,
    habits: Habits,
    door: Door,
    panic: Panic,
    /// Tab's choices, while there is more than one.
    hint: String,
    page: usize,
    ability: Ability,
    gallery: Gallery,
    motion: Motion,
    /// What can be clicked, as last drawn (the topmost first), and what the mouse is over.
    spots: Vec<(Rect, Spot)>,
    over: Option<Spot>,
    /// The window before this one, as it was left.
    before: Option<window::Last>,
    /// The window as last drawn.
    shown: Option<Buffer>,
    /// Where something pasted with the mouse is heard.
    /// (In boxes: a channel keeps what went through it for a while, and a box is wiped once it was taken.)
    events: Option<mpsc::UnboundedSender<Box<Event>>>,
}

impl State {
    /// The chat you see.
    fn current(&self) -> Option<Conversation> {
        match &self.opened {
            Some(chat) => chat.clone(),
            None => self.chats.as_ref().and_then(|chats| chats.current()),
        }
    }

    fn open_key(&self) -> Option<String> {
        key_of(self.current().as_ref())
    }

    fn refresh(&mut self) {
        let Some(chats) = &self.chats else { return };
        self.list = chats.conversations();
        if self.list.is_empty() && chats.key(None).is_none() {
            return; // the store can't be read just now: that is not the same as nobody
        }
        // Nothing is kept of someone you removed: another friend may take the name.
        let open = self.open_key();
        let known: Vec<Option<String>> = self.entries().iter().map(|entry| key_of(entry.as_ref())).chain([open]).collect();
        let door = &mut self.door;
        self.lines.retain(|chat, lines| {
            let stays = known.contains(chat);
            if !stays {
                lines.iter().for_each(|kept| door.let_go(kept));
            }
            stays
        });
        self.drafts.retain(|chat, _| known.contains(chat));
        self.unread.retain(|(chat, _)| known.iter().flatten().any(|known| known == chat));
    }

    /// What is in the box belongs to the chat it was typed in. If another one is open now,
    /// however that came, its own draft is there instead.
    fn follow(&mut self) {
        let open = self.open_key();
        if open == self.input_of {
            return;
        }
        if let Some(open) = open.as_ref().filter(|_| self.own.is_none()) {
            self.unread.retain(|(chat, _)| chat != open);
        }
        let left = std::mem::replace(&mut self.input_of, open);
        self.hint.clear();
        if self.answering {
            self.input = Input::default();
            return;
        }
        let draft = self.drafts.remove(&self.input_of).unwrap_or_default();
        self.drafts.insert(left, std::mem::replace(&mut self.input, draft));
    }

    /// Another line in a chat. `copy`: it waits elsewhere for you to read it.
    fn add(&mut self, chat: Option<String>, line: &Line, copy: bool) {
        let open = self.open_key();
        let kept = if copy { Kept::copy } else { Kept::new }(&self.seal, line, &kept::place(chat.as_deref()));
        self.door.came += u64::from(kept.number().is_some());
        let back = self.reads_back();
        let lines = self.lines.entry(chat.clone()).or_default();
        lines.push(kept);
        // While you read back, what you read stays where it is: for so long a chat may hold twice as much.
        let most = if chat == open && back { 2 * KEEP_LINES } else { KEEP_LINES };
        while lines.len() - usize::from(lines[0].gone.is_some()) > most {
            let Some(dropped) = kept::drop_one(lines) else { break };
            self.door.let_go(&dropped);
        }
        if chat == open {
            self.arrive();
        }
    }

    fn reads_back(&self) -> bool {
        self.scrolled > 0 || self.own.as_ref().is_some_and(|own| own.up > 0)
    }

    /// The open chat has a new line at its end: what is above it moves up, softly.
    fn arrive(&mut self) {
        let (width, height) = self.room;
        if width == 0 || self.seal.is_locked() {
            return; // not drawn yet, or not now
        }
        let rows = self.rows(width, usize::MAX, 1).len();
        let full = self.rows(width, height + rows, usize::MAX).len() > height;
        if self.scrolled > 0 {
            self.scrolled += rows; // stay where you were reading
        }
        if let Some(below) = self.motion.below.as_mut().filter(|_| full) {
            below.at += rows as f32;
            below.goal = self.scrolled as f32;
        }
        let count = self.motion.arrived.as_ref().map_or(0, |(_, count)| *count) + 1;
        self.motion.arrived = Some((Glide::from_to(0.0, 1.0, ARRIVING), count));
    }

    /// The open chat, laid out: see [`lay_out`]. Nothing while Chatty is locked.
    fn rows(&self, width: i32, height: usize, count: usize) -> Vec<Shown> {
        let (lines, key) = (self.visible(), self.open_key());
        let (Some(reader), place) = (self.seal.reader(), kept::place(key.as_deref())) else { return Vec::new() };
        lay_out(lines.len(), |i| lines[i].open(&reader, &place), width, height, count)
    }

    fn warn(&mut self, text: &str) {
        self.warning = Some(Said::new(&self.seal, text));
    }

    fn show(&mut self, line: Line) {
        let here = self.open_key();
        match line.chat.clone() {
            // notices go where you are looking...
            // (in its own window a warning stands over the chat, and is kept in Chatty's own)
            None if self.own.is_some() && line.is_warning() => {
                self.warn(&line.text());
                self.add(None, &line, false);
            }
            None if self.own.is_some() => self.add(here, &line, false),
            None => {
                if here.is_some() {
                    self.add(None, &line, true); // ...and to Home, which has them all
                }
                if line.is_warning() {
                    self.warn(&line.text());
                }
                self.add(here, &line, false);
            }
            Some(chat) if Some(&chat) == here.as_ref() && self.sees() => self.add(here, &line, false),
            Some(chat) => {
                let incoming = line.incoming;
                self.add(Some(chat.clone()), &line, false);
                if incoming {
                    match self.unread.iter_mut().find(|(key, _)| *key == chat) {
                        Some((_, count)) => *count += 1,
                        None => self.unread.push((chat, 1)),
                    }
                }
            }
        }
    }

    /// Whether the end of the open chat is before you. In a terminal it is, or you are told what came below.
    fn sees(&self) -> bool {
        self.own.as_ref().is_none_or(|own| own.page == own::Page::Chat && own.up == 0 && !self.hidden())
    }

    /// The chat waits for a line, or for the answer to a question.
    fn wait_for(&mut self, prompt: String) {
        self.refresh();
        self.follow();
        // The usual prompt follows the chat you open; a question stays as asked.
        self.question = self.chats.as_ref().is_none_or(|chats| prompt != chats.prompt());
        if prompt == YES_OR_NO {
            let menu = self.yes_or_no();
            self.set_menu(Some(menu));
            self.asked = Question::asked();
            let draft = std::mem::take(&mut self.input);
            if !self.answering {
                self.drafts.insert(self.input_of.clone(), draft);
            }
            self.answering = true;
        } else if std::mem::take(&mut self.answering) {
            let draft = self.drafts.remove(&self.input_of).unwrap_or_default();
            // You went on typing after your answer.
            self.ahead = Some((self.input_of.clone(), std::mem::replace(&mut self.input, draft)));
            self.join_ahead();
        }
        self.prompt = prompt;
    }

    fn join_ahead(&mut self) {
        if self.seal.is_locked() {
            return; // once it can be read
        }
        let Some((chat, ahead)) = self.ahead.take() else { return };
        let here = chat == self.input_of && !self.answering;
        let draft = if here { &mut self.input } else { self.drafts.entry(chat).or_default() };
        draft.insert(&self.seal, &ahead.value(&self.seal));
    }

    /// The answers to the question being asked, "No" first: Enter alone never agrees to anything.
    fn yes_or_no(&mut self) -> Menu {
        let title = self.asking.take().map_or_else(|| Title::Own("Your answer".to_owned()), Title::Asked);
        let choices = vec![("No".into(), Action::Run("no".into())), ("Yes".into(), Action::Run("yes".into()))];
        Menu { title, choices, chosen: 0 }
    }

    fn entries(&self) -> Vec<Option<Conversation>> {
        std::iter::once(None).chain(self.list.iter().cloned().map(Some)).collect()
    }

    fn select(&mut self, conversation: Option<Conversation>, typed: &Typing) {
        if self.chats.is_none() {
            return;
        }
        // (in its own window: once its end is on the screen)
        if let Some(key) = key_of(conversation.as_ref()).filter(|_| self.own.is_none()) {
            self.unread.retain(|(chat, _)| *chat != key);
        }
        self.opened = Some(conversation.clone());
        let _ = typed.send(Typed::Opened(conversation));
        self.follow();
        if self.connection != "disconnected" && self.own.is_none() {
            self.warning = None; // seen: it stays in its chat, and in Home
        }
        self.scrolled = 0;
        // Another chat: the one you leave melts into it.
        (self.motion.below, self.motion.arrived) = (None, None);
        if let (Some(shown), false) = (&self.shown, self.motion.still) {
            let area = Rect { x: self.typing_x(), width: self.room.0.max(0) as u16, ..shown.area };
            self.motion.page = Some(Melt::new(shown, area, true));
        }
    }

    /// What is on the clipboard comes as if pasted in the terminal.
    fn paste(&self) {
        if let Some(events) = self.events.clone() {
            std::thread::spawn(move || events.send(Box::new(Event::Paste(crate::clipboard::paste().as_str().into()))));
        }
    }

    fn typing_x(&self) -> u16 {
        self.spots.iter().find(|(_, spot)| *spot == Spot::Typing).map_or(0, |(area, _)| area.x)
    }

    /// Open the next (1) or previous (-1) chat in the list.
    fn move_chat(&mut self, step: isize, typed: &Typing) {
        if self.chats.is_none() {
            return;
        }
        let entries = self.entries();
        let here = self.open_key();
        let index = entries.iter().position(|e| key_of(e.as_ref()) == here).unwrap_or(0) as isize;
        let next = (index + step).rem_euclid(entries.len() as isize) as usize;
        self.select(entries[next].clone(), typed);
    }

    fn scroll(&mut self, rows: isize) {
        if self.own.is_some() {
            return; // (it is laid out in points, and sees to it itself)
        }
        let (width, height) = self.room;
        let all = self.rows(width.max(1), usize::MAX, usize::MAX).len();
        self.scrolled = (self.scrolled as isize + rows).clamp(0, all.saturating_sub(height) as isize) as usize;
    }

    fn visible(&self) -> &[Kept] {
        self.lines.get(&self.open_key()).map_or(&[][..], Vec::as_slice)
    }

    /// The menu opens, changes or closes: what was there melts away.
    fn set_menu(&mut self, menu: Option<Menu>) {
        let area = |spots: &[(Rect, Spot)]| spots.iter().find(|(_, spot)| *spot == Spot::Panel).map(|(area, _)| *area);
        self.motion.light = None;
        if self.menu.is_some() || menu.is_some() {
            let before = area(&self.spots);
            self.motion.menu = match &self.shown {
                Some(shown) if !self.motion.still => {
                    let at = menu.as_ref().and_then(|menu| self.typing_box().map(|at| menu_area(menu, &self.seal, shown.area, at)));
                    let both = before.into_iter().chain(at).reduce(|a, b| a.union(b));
                    both.map(|area| Melt::new(shown, area, false))
                }
                _ => None,
            };
        }
        self.menu = menu;
    }

    fn typing_box(&self) -> Option<(i32, i32)> {
        let (area, _) = self.spots.iter().find(|(_, spot)| *spot == Spot::Typing)?;
        Some((area.x.into(), i32::from(area.y) + 1))
    }

    /// Everything Chatty does, to pick from: no commands to remember.
    fn open_menu(&mut self) {
        if self.chats.is_none() {
            return;
        }
        self.refresh();
        let directs: Vec<Conversation> = self.list.iter().filter(|c| c.group().is_none()).cloned().collect();
        let groups: Vec<Conversation> = self.list.iter().filter(|c| c.group().is_some()).cloned().collect();
        let mut choices: Vec<(String, Action)> = Vec::new();
        if !self.list.is_empty() {
            let talk = self.list.iter().map(|c| (label(Some(c)), Action::Select(Some(c.clone())))).collect();
            choices.push(("Talk to...".into(), Action::Open(Menu::new("Talk to", talk))));
        }
        if let Some(current) = self.current() {
            choices.push((
                format!("Send a photo to {}", label(Some(&current))),
                Action::Fill("/send ".into(), "type or drop the photo here (Tab completes its name), then press Enter".into()),
            ));
        }
        choices.push((
            "Add a friend (paste their invite code)".into(),
            Action::Fill("/add ".into(), "paste your friend's invite code (chatty3....) here, then press Enter".into()),
        ));
        choices.push(("Copy my invite code, to send to a friend".into(), Action::CopyInvite));
        choices.push(("Show my invite code and safety number".into(), Action::Run("/invite".into())));
        if !directs.is_empty() {
            choices.push(("Compare safety numbers with...".into(), pick_contact("Compare safety numbers with", &directs, "/verify")));
            choices.push((
                "Make a group".into(),
                Action::Fill(
                    "/newgroup ".into(),
                    "type the group's name, then the contacts in it, separated by spaces (Tab completes names), then press Enter".into(),
                ),
            ));
        }
        if !groups.is_empty() && !directs.is_empty() {
            let which = groups
                .iter()
                .map(|g| {
                    let outside: Vec<Conversation> =
                        directs.iter().filter(|c| !g.recipients().contains(&c.name().to_owned())).cloned().collect();
                    (label(Some(g)), pick_contact(&format!("Add who to {}?", label(Some(g))), &outside, &format!("/groupadd {}", g.name())))
                })
                .collect();
            choices.push(("Add someone to a group...".into(), Action::Open(Menu::new("Add to which group?", which))));
        }
        if !directs.is_empty() {
            choices.push(("Remove a contact...".into(), pick_contact("Remove which contact?", &directs, "/remove")));
        }
        choices.push((format!("Clear {}", label(self.current().as_ref())), Action::Run("/clear".into())));
        choices.push(("Clear all chats".into(), Action::Run("/clear all".into())));
        if self.connection == HIDDEN {
            choices.push(("Go online: friends see you, and can reach you".into(), Action::Run("/online".into())));
        } else {
            choices.push(("Appear offline, except to those you write to".into(), Action::Run("/offline".into())));
        }
        if self.door.check.is_some() {
            choices.push(("Lock Chatty now (Ctrl-L)".into(), Action::Lock));
        }
        if self.panic.erase.is_some() {
            choices.push(("Erase your keys from this computer (Ctrl-X)".into(), Action::Erase));
        }
        choices.push(("All commands (help)".into(), Action::Run("/help".into())));
        choices.push(("Quit Chatty".into(), Action::Quit));
        self.set_menu(Some(Menu::new("Chatty", choices)));
    }

    /// Complete the command or name before the cursor, as far as it is certain.
    fn complete(&mut self) {
        let Some(chats) = self.chats.clone() else { return };
        let mut after = self.input.chars(&self.seal);
        let text: String = after.drain(..self.input.cursor.min(after.len())).collect();
        if !text.starts_with('/') {
            return;
        }
        let (commands, contacts, groups) = chats.completions();
        let words: Vec<&str> = text.split(' ').collect();
        let word = *words.last().unwrap_or(&"");
        let (command, position) = (words[0], words.len() - 1);
        let sending = ["/send", "/send!"].contains(&command);
        let mut paths = false;
        let names: Vec<String> = if position == 0 {
            commands
        } else if sending && position >= 2 {
            paths = true;
            Vec::new()
        } else if ["/newgroup", "/groupadd"].contains(&command) && position >= 2 {
            contacts
        } else if command == "/groupadd" && position == 1 {
            groups
        } else if ["/verify", "/remove"].contains(&command) && position == 1 {
            contacts
        } else if (sending || ["/to", "/msg"].contains(&command)) && position == 1 {
            paths = sending && !word.is_empty();
            [contacts, groups].concat()
        } else {
            return;
        };
        let (start, typed) = if paths && position >= 2 {
            let start = words[..2].iter().map(|w| w.len() + 1).sum::<usize>();
            (start, text[start..].to_owned())
        } else {
            (text.len() - word.len(), word.to_owned())
        };
        let mut found: Vec<String> = names.into_iter().filter(|n| n.starts_with(&typed)).map(|n| format!("{n} ")).collect();
        if paths {
            found.extend(complete_path(&typed));
        }
        found.sort();
        found.dedup();
        let Some(first) = found.first() else { return };
        let common: String = found
            .iter()
            .fold(first.clone(), |common, f| common.chars().zip(f.chars()).take_while(|(a, b)| a == b).map(|(a, _)| a).collect());
        self.hint = if found.len() > 1 { found.iter().map(|f| f.trim_end()).collect::<Vec<_>>().join("  ") } else { String::new() };
        let before: String = text.chars().take(text[..start].chars().count()).collect();
        let after: String = after.into_iter().collect();
        let completed = format!("{before}{}", if common.len() > typed.len() { &common } else { &typed });
        self.input.set(&self.seal, &format!("{completed}{after}"));
        self.input.cursor = completed.chars().count();
    }
}

/// File names that start as `typed` does (a path, maybe with ~, as `cli::typed_path` reads it).
fn complete_path(typed: &str) -> Vec<String> {
    let expanded = match typed.strip_prefix('~') {
        Some("") => return vec!["~/".into()],
        Some(rest) if rest.starts_with(['/', std::path::MAIN_SEPARATOR]) => format!("{}{rest}", crate::cli::user_home().display()),
        _ => typed.to_owned(),
    };
    let (folder, start) = match expanded.rfind(['/', std::path::MAIN_SEPARATOR]) {
        Some(at) => (PathBuf::from(&expanded[..=at]), &expanded[at + 1..]),
        None => (PathBuf::from("."), expanded.as_str()),
    };
    let shown = &typed[..typed.len() - start.len()];
    let Ok(entries) = std::fs::read_dir(if folder.as_os_str().is_empty() { Path::new(".") } else { &folder }) else { return Vec::new() };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with(start) || (start.is_empty() && name.starts_with('.')) {
                return None;
            }
            let folder = entry.file_type().is_ok_and(|t| t.is_dir());
            Some(format!("{shown}{name}{}", if folder { "/" } else { "" }))
        })
        .take(200)
        .collect()
}

/// The chat's window, for [`wipe_now`].
static OPEN: Mutex<Weak<Mutex<State>>> = Mutex::new(Weak::new());
/// How long that waits for a frame that is being drawn.
const WIPED_WITHIN: Duration = Duration::from_millis(100);

/// Wipe what the chat's window holds, for good, because Chatty is about to end: the key of all that is kept, what is drawn,
/// and what is being typed. Any thread may call it, also one that must not wait: it takes a tenth of a second at most.
/// False if a part of it could not be reached in that time.
pub fn wipe_now() -> bool {
    let deadline = Instant::now() + WIPED_WITHIN;
    let state = window::try_until(&OPEN, deadline).map(|open| open.upgrade());
    let wiped = match state {
        Some(Some(state)) => window::try_until(&state, deadline).map(|mut state| state.wipe()).is_some(),
        Some(None) => true, // there is no window
        None => false,
    };
    window::wipe(deadline) && wiped
}

/// Chats on the left, the open chat on the right, what you type at the bottom.
pub struct ChatApp {
    state: Arc<Mutex<State>>,
    typed: Typing,
    lines: tokio::sync::Mutex<mpsc::UnboundedReceiver<Typed>>,
    redraw: Arc<Notify>,
    leaving: Arc<AtomicBool>,
    running: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Chatty's own, until it is drawn in.
    window: Mutex<Option<crate::ui::Window>>,
    /// Why that one is gone, if you did not close it.
    failed: Arc<Mutex<Option<String>>>,
    /// Told when what was drawn before a lock is gone from memory.
    wiped: Arc<Condvar>,
}

impl ChatApp {
    pub fn new(title: &str) -> ChatApp {
        let (typed, lines) = mpsc::unbounded_channel();
        let redraw = Arc::new(Notify::new());
        let state = State {
            own: None,
            seal: Seal::new(),
            title: title.to_owned(),
            connection: "connecting".into(),
            chats: None,
            opened: None,
            list: Vec::new(),
            lines: HashMap::from([(None, Vec::new())]),
            unread: Vec::new(),
            scrolled: 0,
            warning: None,
            prompt: "> ".into(),
            question: false,
            menu: None,
            asking: None,
            asked: Question::default(),
            input: Input::default(),
            input_of: None,
            drafts: HashMap::new(),
            ahead: None,
            answering: false,
            waiting: Waiting::default(),
            left: watch::Sender::default(),
            habits: Protection::default().into(),
            door: Door::default(),
            panic: Panic::default(),
            hint: String::new(),
            page: 10,
            ability: Ability::here(),
            gallery: Gallery::new({
                let redraw = redraw.clone();
                move || redraw.notify_one()
            }),
            room: (0, 0),
            motion: Motion { still: motion::still() || Ability::here().depth == Depth::None, ..Motion::default() },
            spots: Vec::new(),
            over: None,
            before: None,
            shown: None,
            events: None,
        };
        ChatApp {
            state: Arc::new(Mutex::new(state)),
            typed,
            lines: tokio::sync::Mutex::new(lines),
            redraw,
            leaving: Arc::new(AtomicBool::new(false)),
            running: Mutex::new(None),
            window: Mutex::new(None),
            failed: Arc::default(),
            wiped: Arc::default(),
        }
    }

    /// The chat in Chatty's own window.
    pub fn in_window(title: &str, window: crate::ui::Window) -> ChatApp {
        let app = ChatApp::new(title);
        app.state.lock().unwrap().own = Some(own::Own::new(window.size()));
        *app.window.lock().unwrap() = Some(window);
        app
    }

    /// The chat that has this number in [`crate::surface::FilesTo`].
    pub fn chat_numbered(&self, number: u32) -> Option<Conversation> {
        self.state.lock().unwrap().chat_numbered(number)
    }

    pub fn attach(&self, chats: Arc<dyn ChatList>) {
        let mut state = self.state.lock().unwrap();
        state.chats = Some(chats);
        state.refresh();
    }

    pub fn set_connection(&self, connection: &str) {
        self.state.lock().unwrap().connection = connection.to_owned();
        self.redraw.notify_one();
    }

    /// Open what the window holds with your identity: as a chat starts, and at each unlock, before the
    /// [`Check`] says that the passphrase is right. Until the first time, the window can't lock.
    pub fn unseal(&self, identity: &Identity) -> Result<(), SealError> {
        self.state.lock().unwrap().unseal(identity)
    }

    /// What is told as the window locks (true) and opens (false), and now if it is locked. It must be quick, and may
    /// not use the window.
    pub fn when_locked(&self, told: Arc<dyn Fn(bool) + Send + Sync>) {
        let mut state = self.state.lock().unwrap();
        if state.door.lock.is_some() {
            told(true);
        }
        state.door.told = Some(told);
    }

    /// What opens the window again once it is locked. Without it, it never locks.
    pub fn open_with(&self, check: Check) {
        self.state.lock().unwrap().door.check = Some(check);
    }

    /// What the panic key does: it returns what to say about it, and then Chatty ends. Without
    /// it, there is no such key.
    pub fn erase_with(&self, erase: Erase) {
        self.state.lock().unwrap().panic.erase = Some(erase);
    }

    /// Hide the chats until your passphrase is typed, and forget what you have read. `why`
    /// is shown, if it is not empty. Returns at once: false if it can't lock, true also if it
    /// was locked already.
    pub fn lock(&self, why: &str) -> bool {
        let locked = self.running.lock().unwrap().is_some() && self.state.lock().unwrap().lock(why);
        self.redraw.notify_one();
        locked
    }

    /// Lock, because the computer goes to sleep, say: a passphrase being typed or checked is forgotten too. The keys
    /// go at once. Then this waits, `within` a time, until what was drawn is gone as well, from memory and from the screen.
    pub fn lock_now(&self, why: &str, within: Duration) -> Answer {
        if self.running.lock().unwrap().is_none() {
            return Answer::Cannot;
        }
        let mut state = self.state.lock().unwrap();
        if !state.lock_now(why) {
            return Answer::Cannot;
        }
        self.redraw.notify_one();
        let (state, _) = self.wiped.wait_timeout_while(state, within, |state| state.door.lock.is_some() && !state.door.wiped).unwrap();
        if state.door.wiped {
            Answer::Locked
        } else {
            Answer::Half
        }
    }

    /// Whether Chatty is locked, each time that changes.
    pub fn locks(&self) -> watch::Receiver<bool> {
        self.state.lock().unwrap().door.now.subscribe()
    }

    /// Wait until you leave, whatever the chat does meanwhile.
    pub async fn left(&self) {
        let mut left = self.state.lock().unwrap().left.subscribe();
        if left.wait_for(|left| *left).await.is_err() {
            std::future::pending().await
        }
    }

    /// Why its own window is gone, if you did not close it.
    pub fn failure(&self) -> Option<String> {
        self.failed.lock().unwrap().take()
    }

    /// Something the window shows has changed.
    pub fn redraw(&self) {
        self.redraw.notify_one();
    }

    /// Open the window, if it is not open yet.
    pub fn start(&self) {
        let mut running = self.running.lock().unwrap();
        if running.is_some() {
            return;
        }
        let (state, typed, redraw, leaving) = (self.state.clone(), self.typed.clone(), self.redraw.clone(), self.leaving.clone());
        *OPEN.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(&self.state);
        let wiped = self.wiped.clone();
        let window = self.window.lock().unwrap().take();
        let failed = self.failed.clone();
        *running = Some(tokio::spawn(async move {
            let ended = match window {
                Some(window) => {
                    let ended = own::run(window, state.clone(), typed.clone(), redraw, leaving, wiped).await;
                    ended.or_else(|e| {
                        *failed.lock().unwrap() =
                            Some(format!("Chatty's window ended by itself, and the chat with it ({e}). Open it again to chat"));
                        Ok(())
                    })
                }
                None => run(state.clone(), typed.clone(), redraw, leaving, wiped).await,
            };
            state.lock().unwrap().door.asks = None; // nobody can answer any more
            if let Err(e) = ended {
                eprintln!("the chat window failed: {e}");
            }
            state.lock().unwrap().leave(&typed);
        }));
    }

    /// The next line, with the chat open that it was typed in; None when you leave.
    async fn next_line(&self, lines: &mut mpsc::UnboundedReceiver<Typed>) -> Option<String> {
        loop {
            match lines.recv().await? {
                Typed::Line(line) => return Some(line),
                Typed::Opened(chat) => self.turn_to(chat),
                Typed::Do(number) => self.not_now(number, "A question came first. Try again."),
                Typed::Leave => return None,
            }
        }
    }

    /// What this number stands for is not done.
    fn not_now(&self, number: u32, why: &str) {
        drop(self.state.lock().unwrap().waiting.take(number));
        self.came(number, Came::Refused(why.into()));
    }

    /// All that you typed before you opened `chat` is handled: the next line goes there.
    fn turn_to(&self, chat: Option<Conversation>) {
        let mut state = self.state.lock().unwrap();
        if state.opened.as_ref() == Some(&chat) {
            state.opened = None;
        }
        if let Some(chats) = &state.chats {
            chats.open(chat);
        }
        self.redraw.notify_one();
    }
}

impl Screen for ChatApp {
    fn show(&self, line: Line) {
        self.state.lock().unwrap().show(line);
        crate::hardening::scrub_stack();
        self.redraw.notify_one();
    }

    fn lock(&self, why: &str) -> bool {
        ChatApp::lock(self, why)
    }

    fn passphrase_for(&self, why: String, check: Check) -> BoxFuture<'_, Option<bool>> {
        Box::pin(async move {
            if self.running.lock().unwrap().is_none() || self.leaving.load(Ordering::SeqCst) {
                return None;
            }
            let answer = self.state.lock().unwrap().ask_for(why, check);
            self.redraw.notify_one();
            Some(answer.await.unwrap_or(false))
        })
    }

    fn clear(&self, what: Clear) -> bool {
        self.state.lock().unwrap().clear(what);
        self.redraw.notify_one();
        true
    }

    fn asking(&self, question: &str) {
        let mut state = self.state.lock().unwrap();
        state.asking = Some(Said::new(&state.seal, question));
    }

    fn read_line(&self, prompt: String) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            if self.leaving.load(Ordering::SeqCst) {
                return None;
            }
            self.start();
            let question = prompt == YES_OR_NO;
            self.state.lock().unwrap().wait_for(prompt);
            self.redraw.notify_one();
            let mut lines = self.lines.lock().await;
            let (mut early, mut left) = (Vec::new(), false);
            // What was on its way before a question came up does not answer it (but you may leave).
            while let Some(typed) = question.then(|| lines.try_recv().ok()).flatten() {
                match typed {
                    Typed::Line(line) if line.trim().is_empty() => {}
                    Typed::Line(line) => early.push(line),
                    Typed::Opened(chat) => self.turn_to(chat),
                    Typed::Do(number) => self.not_now(number, ""),
                    Typed::Leave => left = true,
                }
            }
            if !early.is_empty() {
                self.show(notice(&format!("not sent, because this question came first: {}", cut(&early.join(" | "), 80))));
            }
            let line = if left { None } else { self.next_line(&mut lines).await };
            if line.is_none() {
                self.leaving.store(true, Ordering::SeqCst);
            }
            line
        })
    }

    fn next_wish(&self, prompt: String) -> BoxFuture<'_, Option<Wish>> {
        Box::pin(async move {
            if self.state.lock().unwrap().own.is_none() {
                return self.read_line(prompt).await.map(Wish::Line);
            }
            if self.leaving.load(Ordering::SeqCst) {
                return None;
            }
            self.start();
            let mut lines = self.lines.lock().await;
            loop {
                match lines.recv().await {
                    Some(Typed::Line(line)) => return Some(Wish::Line(line)),
                    Some(Typed::Do(number)) => {
                        let act = self.state.lock().unwrap().waiting.take(number);
                        if let Some(act) = act {
                            return Some(Wish::Act(number, act));
                        }
                    }
                    Some(Typed::Opened(chat)) => self.turn_to(chat),
                    Some(Typed::Leave) | None => {
                        self.leaving.store(true, Ordering::SeqCst);
                        return None;
                    }
                }
            }
        })
    }

    fn came(&self, number: u32, came: Came) {
        let typed = self.typed.clone();
        self.state.lock().unwrap().came(number, came, &typed);
        self.redraw.notify_one();
    }

    fn ready(&self, number: u32) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            let mut locks = self.locks();
            let open = locks.wait_for(|locked| !*locked).await.is_ok();
            open && self.state.lock().unwrap().waiting.holds(number)
        })
    }

    fn message(&self, number: u32) -> Option<Zeroizing<String>> {
        let state = self.state.lock().unwrap();
        state.waiting.text(&state.seal, number).filter(|_| state.door.lock.is_none())
    }

    fn connection_lost(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if self.running.lock().unwrap().is_none() || self.leaving.load(Ordering::SeqCst) {
                return;
            }
            if self.state.lock().unwrap().own.is_some() {
                self.set_connection("disconnected");
                self.show(notice("WARNING: Chatty is disconnected. Close the window, and open Chatty again"));
                while let Some(Wish::Act(number, _)) = self.next_wish(String::new()).await {
                    self.came(number, Came::Refused("Chatty is disconnected. Close the window, and open Chatty again.".into()));
                }
                return;
            }
            {
                let mut state = self.state.lock().unwrap();
                state.connection = "disconnected".into();
                state.menu = None;
                state.warn("Disconnected: press Enter to leave");
                state.prompt = "press Enter to leave> ".into();
                state.question = true;
                state.asked = Question::asked();
            }
            self.redraw.notify_one();
            let mut lines = self.lines.lock().await;
            // A message you were still typing does not mean "leave", and does not go unnoticed.
            while self.next_line(&mut lines).await.is_some_and(|line| !line.trim().is_empty()) {
                self.show(notice("not sent: Chatty is disconnected. Press Enter once more to leave"));
            }
        })
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.leaving.store(true, Ordering::SeqCst);
            self.redraw.notify_one();
            let running = self.running.lock().unwrap().take();
            if let Some(running) = running {
                let _ = running.await;
            }
            // (it was never opened: whoever says why may need it)
            if let Some(window) = self.window.lock().unwrap().take() {
                crate::ui::leave(window);
            }
        })
    }
}

/// What a lock left to do. True if what is on the screen is to be forgotten.
fn before_a_frame(state: &mut State, events: &mut mpsc::UnboundedReceiver<Box<Event>>) -> bool {
    if std::mem::take(&mut state.door.drain) {
        // Typed before Chatty locked by itself: no part of your passphrase.
        while events.try_recv().is_ok() {}
    }
    std::mem::take(&mut state.door.forget)
}

/// The window: draws, and turns keys into what you type, until you leave.
async fn run(
    state: Arc<Mutex<State>>,
    typed: Typing,
    redraw: Arc<Notify>,
    leaving: Arc<AtomicBool>,
    wiped: Arc<Condvar>,
) -> std::io::Result<()> {
    let ready = redraw.clone();
    let mut window = Window::open(move || ready.notify_one())?;
    let (events_tx, mut events) = mpsc::unbounded_channel();
    {
        let mut state = state.lock().unwrap();
        state.events = Some(events_tx.clone());
        state.before = window::left();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let reading = stop.clone();
    // Where the system says when the window gets another size, the reader can sleep until something happens.
    #[cfg(unix)]
    let mut resized =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()).ok().filter(|_| secret_input::can_wake());
    #[cfg(unix)]
    let wait = if resized.is_some() { READ_AGAIN } else { READ };
    #[cfg(not(unix))]
    let wait = READ;
    let reader = std::thread::spawn(move || {
        while !reading.load(Ordering::SeqCst) {
            if secret_input::poll(wait).unwrap_or(false) {
                match secret_input::read() {
                    Ok(event) => {
                        if events_tx.send(Box::new(event)).is_err() {
                            return;
                        }
                        // What you type stays in no register of this thread either, while it waits for more.
                        crate::hardening::scrub_stack();
                    }
                    Err(_) => return,
                }
            }
        }
    });
    let mut refresh = tokio::time::interval(REFRESH);
    let (mut last, mut moved, mut changed) = (Instant::now(), false, true);
    let mut erasing = None;
    // What was on the screen is to go from it: whether the frame that does it was drawn.
    let mut hidden = None;
    let result = loop {
        if leaving.load(Ordering::SeqCst) {
            break Ok(());
        }
        if hidden == Some(true) {
            match window.written() {
                Err(e) => break Err(e),
                Ok(false) => {}
                Ok(true) => {
                    hidden = None;
                    let mut state = state.lock().unwrap();
                    // (locked meanwhile: that is for the next frame)
                    state.door.wiped = !state.door.forget;
                    wiped.notify_all();
                }
            }
        }
        let start = Instant::now();
        let moving = {
            let mut state = state.lock().unwrap();
            // What was at rest starts to move with this frame, however long ago the last one was.
            let dt = if moved { last.elapsed() } else { Duration::ZERO };
            last = start;
            state.motion.step(dt.as_secs_f32())
        };
        if before_a_frame(&mut state.lock().unwrap(), &mut events) {
            window.forget();
            hidden = Some(false);
        }
        match window.try_draw(|buf| {
            let mut state = state.lock().unwrap();
            render(buf, &mut state);
            state.shown = Some(buf.clone());
        }) {
            Err(e) => break Err(e),
            // (if the terminal is behind, `ready` has it drawn later)
            Ok(drawn) => hidden = hidden.map(|before| before | drawn),
        }
        if hidden == Some(true) {
            match window.written() {
                Err(e) => break Err(e),
                Ok(true) => redraw.notify_one(),
                Ok(false) => {}
            }
        }
        // What you read or typed stays in no register of a thread that has nothing to do now.
        crate::hardening::scrub_stack();
        // What was drawn may have sent something on its way: look once more after a change.
        let next = tokio::time::sleep_until((start + FRAME).into());
        let again = moving || changed;
        moved = again;
        changed = true;
        #[cfg(unix)]
        let another_size = async {
            match &mut resized {
                Some(resized) => drop(resized.recv().await),
                None => std::future::pending().await,
            }
        };
        #[cfg(not(unix))]
        let another_size = std::future::pending::<()>();
        tokio::select! {
            // (the reader says what it is)
            () = another_size => secret_input::wake(),
            event = events.recv() => match event {
                Some(event) => {
                    let mut together = vec![*event];
                    // Something pasted comes in many events: take them as one.
                    while let Ok(Some(event)) = tokio::time::timeout(Duration::from_millis(if together.len() > 3 { 5 } else { 0 }), events.recv()).await {
                        together.push(*event);
                        if together.len() >= 2 * MAX_INPUT {
                            break;
                        }
                    }
                    // Where you are now, whatever else came with it.
                    let left = together.iter().rfind(|event| matches!(event, Event::FocusLost | Event::FocusGained)).cloned();
                    let mut now = state.lock().unwrap();
                    if std::mem::take(&mut now.door.drain) {
                        // (it locked just as these came)
                        while events.try_recv().is_ok() {}
                        continue;
                    }
                    now.hear(&together);
                    for event in gather(together) {
                        handle(&mut now, event, &typed);
                    }
                    if left == Some(Event::FocusLost) {
                        handle(&mut now, Event::FocusLost, &typed);
                    }
                    if let Some(erase) = now.panic.take_meant() {
                        // At once: closing the window can wait.
                        erasing = Some(std::thread::spawn(move || erase()));
                        break Ok(());
                    }
                    if let Some(Trying { passphrase, check, page }) = now.door.trying.take() {
                        let (state, redraw) = (state.clone(), redraw.clone());
                        tokio::task::spawn_blocking(move || {
                            let result = check(passphrase);
                            state.lock().unwrap().tried(page, result);
                            redraw.notify_one();
                        });
                    }
                }
                None => break Ok(()),
            },
            _ = redraw.notified() => {}
            _ = refresh.tick() => {
                crate::integrity::still_looking();
                let mut state = state.lock().unwrap();
                state.refresh();
                state.tidy(Instant::now(), SystemTime::now());
            }
            _ = next, if again => changed = false,
        }
    };
    stop.store(true, Ordering::SeqCst);
    secret_input::wake();
    let _ = tokio::task::spawn_blocking(move || reader.join()).await;
    window.close(false);
    if let Some(erasing) = erasing {
        let said = erasing.join().unwrap_or_default();
        wipe_now();
        crate::locked::wipe_all();
        eprintln!("{said}");
        std::process::exit(0); // at once: what else runs here has nothing left to do
    }
    result
}

fn handle(state: &mut State, event: Event, typed: &Typing) {
    if state.panic.takes(&event, Instant::now()) {
        return;
    }
    if state.at_the_door(&event, typed) {
        return;
    }
    state.follow();
    match event {
        Event::Key(key) if key.kind == KeyEventKind::Release => {}
        Event::Key(key) if !leaves(&key) && state.asked.too_soon() => {}
        Event::Key(key) => handle_key(state, key, typed),
        Event::Mouse(mouse) => handle_mouse(state, mouse, typed),
        Event::Paste(_) if state.asked.too_soon() => {}
        Event::Paste(text) => {
            if state.menu.is_some() {
                state.set_menu(None); // typing instead of picking
            }
            state.input.insert(&state.seal, &text.replace(['\r', '\n', '\t'], " "));
        }
        _ => {}
    }
}

/// Ctrl-C, Ctrl-D and Ctrl-Q: out of the chat, whatever it asks.
fn leaves(key: &KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'd' | 'q'))
}

fn handle_mouse(state: &mut State, mouse: MouseEvent, typed: &Typing) {
    let at = (mouse.column, mouse.row).into();
    let over = state.spots.iter().find(|(area, _)| area.contains(at)).map(|(_, spot)| *spot);
    // Under an open menu, only the menu is there.
    state.over = over.filter(|spot| state.menu.is_none() || matches!(spot, Spot::Choice(_) | Spot::Panel));
    match mouse.kind {
        MouseEventKind::ScrollUp => state.scroll(WHEEL),
        MouseEventKind::ScrollDown => state.scroll(-WHEEL),
        // As terminals do, when they have the mouse to themselves.
        MouseEventKind::Down(MouseButton::Right) => {
            state.paste();
        }
        MouseEventKind::Down(MouseButton::Left) if state.asked.click_too_soon() => {}
        MouseEventKind::Down(MouseButton::Left) => match state.over {
            Some(Spot::Choice(i)) => {
                if let Some(action) = state.menu.as_ref().and_then(|menu| menu.choices.get(i)).map(|(_, action)| action.clone()) {
                    state.set_menu(None);
                    act(state, action, typed);
                }
            }
            Some(Spot::Chat(i)) => {
                if let Some(chat) = state.entries().get(i).cloned() {
                    state.select(chat, typed);
                }
            }
            Some(Spot::Menu) if !state.question => state.open_menu(),
            // Beside a menu: it closes. A question waits for its answer.
            None if state.menu.is_some() && !state.question => state.set_menu(None),
            _ => {}
        },
        _ => {}
    }
}

fn act(state: &mut State, action: Action, typed: &Typing) {
    match action {
        Action::Run(command) if command.is_empty() => {}
        Action::Run(command) => {
            let _ = typed.send(Typed::Line(command));
        }
        Action::Fill(start, hint) => {
            state.input.set(&state.seal, &start);
            state.show(notice(&hint));
        }
        Action::Select(conversation) => state.select(conversation, typed),
        Action::Open(menu) => state.set_menu(Some(menu)),
        Action::CopyInvite => match state.chats.as_ref().and_then(|chats| chats.invite()) {
            Some(code) if crate::clipboard::copy(&code) => {
                state.show(notice("your invite code is copied: paste it to your friend in the next 5 minutes"));
            }
            // no clipboard here: show it, to copy with the mouse
            _ => drop(typed.send(Typed::Line("/invite".into()))),
        },
        Action::Lock => drop(state.lock("")),
        Action::Erase => state.panic.ask(Instant::now()),
        Action::Quit => state.leave(typed),
    }
}

fn handle_key(state: &mut State, key: KeyEvent, typed: &Typing) {
    let control = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    let typed_nothing = state.input.is_empty();
    if key.code != KeyCode::Tab {
        state.hint.clear();
    }
    if let Some(menu) = state.menu.as_mut() {
        match key.code {
            KeyCode::Enter if typed_nothing => {
                let action = menu.choices[menu.chosen].1.clone();
                state.set_menu(None);
                return act(state, action, typed);
            }
            KeyCode::Up => {
                menu.chosen = (menu.chosen + menu.choices.len() - 1) % menu.choices.len();
                return;
            }
            KeyCode::Down => {
                menu.chosen = (menu.chosen + 1) % menu.choices.len();
                return;
            }
            KeyCode::Esc => {
                state.set_menu(None);
                return;
            }
            _ => {}
        }
    }
    match key.code {
        KeyCode::Enter if typed_nothing && state.chats.is_some() && !state.question => state.open_menu(),
        KeyCode::Enter => {
            let line = state.input.take(&state.seal);
            state.scrolled = 0;
            let _ = typed.send(Typed::Line(line));
        }
        KeyCode::Char('n') if control => state.move_chat(1, typed),
        KeyCode::Char('p') if control => state.move_chat(-1, typed),
        KeyCode::Down if alt => state.move_chat(1, typed),
        KeyCode::Up if alt => state.move_chat(-1, typed),
        KeyCode::Char('l') if control => drop(state.lock("")),
        KeyCode::Char('q') if control => state.leave(typed),
        KeyCode::Char('c') | KeyCode::Char('d') if control => {
            if typed_nothing {
                state.leave(typed);
            } else {
                state.input.set(&state.seal, ""); // first a half-typed line goes, then the chat
            }
        }
        KeyCode::Char('u') if control => {
            state.input.edit(&state.seal, |text, cursor| drop(text.drain(..std::mem::take(cursor))));
        }
        KeyCode::Char('a') if control => state.input.cursor = 0,
        KeyCode::Char('e') if control => state.input.cursor = state.input.len(),
        KeyCode::PageUp => state.scroll(state.page as isize),
        KeyCode::PageDown => state.scroll(-(state.page as isize)),
        KeyCode::F(1) if !state.question => state.open_menu(),
        KeyCode::Tab => state.complete(),
        // Nothing typed: the arrows go through your friends.
        KeyCode::Up if typed_nothing && state.input.browsing.is_none() => state.move_chat(-1, typed),
        KeyCode::Down if typed_nothing && state.input.browsing.is_none() => state.move_chat(1, typed),
        KeyCode::Up => state.input.back_in_history(&state.seal, -1),
        KeyCode::Down => state.input.back_in_history(&state.seal, 1),
        KeyCode::Left => state.input.cursor = state.input.cursor.saturating_sub(1),
        KeyCode::Right => state.input.cursor = (state.input.cursor + 1).min(state.input.len()),
        KeyCode::Home => state.input.cursor = 0,
        KeyCode::End => state.input.cursor = state.input.len(),
        KeyCode::Backspace if state.input.cursor > 0 => {
            state.input.edit(&state.seal, |text, cursor| {
                *cursor -= 1;
                text.remove(*cursor);
            });
        }
        KeyCode::Delete if state.input.cursor < state.input.len() => {
            state.input.edit(&state.seal, |text, cursor| {
                text.remove(*cursor);
            });
        }
        KeyCode::Char(c) if !control && !alt => {
            if state.menu.is_some() {
                state.set_menu(None); // typing instead of picking
            }
            state.input.insert(&state.seal, &c.to_string());
        }
        _ => {}
    }
}

// --- drawing ---------------------------------------------------------------------------

/// Where everything goes, for a window of this size.
struct Places {
    /// Above and below everything.
    margin: i32,
    /// Chats with their rings; otherwise a line for each.
    rings: bool,
    /// The messages: from this column, up to that one.
    left: i32,
    right: i32,
    /// The box you type in.
    typing: i32,
    /// The last line: what to press, or what is wrong.
    foot: i32,
    /// The large rings, where there is room for them.
    beside: Option<Rect>,
}

/// Rows each chat takes in the list, with its ring.
const CHAT_ROWS: i32 = 5;

impl Places {
    fn new(area: Rect, ability: Ability, chats: usize, widest: usize) -> Places {
        let (width, height) = (i32::from(area.width), i32::from(area.height));
        let margin = if height >= 28 { 2 } else { i32::from(height >= 20) };
        let foot = height - 1 - margin.min(1);
        let art = ability.depth == Depth::Full;
        let rings = art && width >= 96 && margin + chats as i32 * CHAT_ROWS < foot;
        let left = if rings { 33 } else { (widest as i32 + 11).clamp(15, 28).min(width / 2) };
        let mut right = width - if width >= 60 { 3 } else { 1 };
        let mut beside = None;
        if art && width >= 108 {
            right = left + ((width - left) * 11 / 20).clamp(44, 84);
            let x = (right + 3) as u16;
            beside = Some(Rect { x, y: 0, width: area.width - x, height: area.height });
        }
        Places { margin, rings, left, right, typing: foot - if height >= 14 { 2 } else { 1 }, foot, beside }
    }
}

/// One row of a chat: its text, and whether it stands on the right, where yours are.
struct Shown {
    row: Row<'static>,
    from: i32,
    /// The line it is of, counted from the newest.
    line: usize,
}

/// A line of a chat, taken apart: who, when, and what.
struct Words<'a> {
    /// The time, who said it, and whether that was you. None: Chatty itself.
    by: Option<(&'a str, &'a str, bool)>,
    /// The group a message claims, which is not one of yours.
    unconfirmed: Option<&'a str>,
    text: String,
    style: Look,
}

/// How Chatty's own words look between a friend's: slanted too, for terminals without colour.
fn own_words() -> Look {
    ink(ASH).add_modifier(ratatui::style::Modifier::ITALIC)
}

impl Words<'_> {
    fn of(line: &Line) -> Words<'_> {
        let part = |style: Style| line.parts.iter().find(|(s, _)| *s == style).map(|(_, text)| text.trim());
        let time = part(Style::Time).map(|t| t.trim_matches(['[', ']']));
        let sender = part(Style::Sender).map(|name| (name, false)).or(part(Style::Own).map(|name| (name, true)));
        if let (Some(time), Some((name, own))) = (time, sender) {
            // What Chatty says of a file is in the colour of its notices, which no message has.
            let file = line.parts.iter().any(|(s, _)| *s == Style::File);
            let text: String =
                line.parts.iter().filter(|(s, _)| matches!(s, Style::Plain | Style::File)).map(|(_, text)| text.as_str()).collect();
            let text = text.strip_prefix(": ").or(text.strip_prefix(' ')).unwrap_or(&text).to_owned();
            return Words {
                by: Some((time, name, own)),
                unconfirmed: part(Style::Warning),
                text,
                style: if file { own_words() } else { ink(BONE) },
            };
        }
        let text = line.text();
        let style = match line.parts.first() {
            Some((Style::Warning, _)) => ink(ALARM),
            Some((Style::Notice, _)) => ink(ASH),
            _ => ink(BONE),
        };
        Words { by: None, unconfirmed: None, text: text.strip_prefix("* ").unwrap_or(&text).to_owned(), style }
    }
}

/// The last `height` rows of `lines` lines, `width` columns wide, of at most the last `count` of them.
/// `line` gives each: no more than two are open at once.
fn lay_out(lines: usize, line: impl Fn(usize) -> Line, width: i32, height: usize, count: usize) -> Vec<Shown> {
    let mut rows: Vec<Shown> = Vec::new(); // the last first
    let mut next = None;
    for (n, i) in (0..lines).rev().take(count).enumerate() {
        if rows.len() >= height {
            break;
        }
        let this = next.take().unwrap_or_else(|| line(i));
        next = i.checked_sub(1).map(&line);
        let said = Words::of(&this);
        let before = next.as_ref().map(Words::of);
        let own = said.by.is_some_and(|(_, _, own)| own);
        // Yours stand on the right, and leave some of the left free, so they are told apart at a glance.
        let most = if said.by.is_some() { (width * 9 / 10).max(10) } else { width };
        // Each row of a friend's has a mark, and each but the first of Chatty's own is set in:
        // only a name, or a word of Chatty's, starts where names do.
        let theirs = said.by.is_some() && !own;
        let text = crate::screen::displayable(&said.text);
        let text = if theirs {
            wrap_words(&crate::screen::close_gaps(&text), most as usize - columns(THEIRS))
        } else if own {
            wrap_words(&text, most as usize)
        } else {
            crate::screen::hang(&text, most.max(1) as usize)
        };
        let from = if own { width - text.iter().map(|t| columns(t)).max().unwrap_or(0) as i32 } else { 0 };
        rows.extend(text.into_iter().rev().map(|t| {
            let mark = theirs.then(|| Span::styled(THEIRS, ink(ASH)));
            Shown { row: Row::from_iter(mark.into_iter().chain([Span::styled(t, said.style)])), from, line: n }
        }));
        let goes_on = before
            .as_ref()
            .is_some_and(|b| b.by == said.by && b.unconfirmed == said.unconfirmed && (said.by.is_some() || b.style == ink(BONE)));
        if goes_on {
            continue;
        }
        if let Some((time, name, own)) = said.by {
            let mut spans = vec![Span::styled(name.to_owned(), ink(if own { LIME } else { VIOLET }))];
            if let Some(group) = said.unconfirmed {
                spans.push(Span::styled(format!(" {group}"), ink(ALARM)));
            }
            spans.push(Span::styled(format!(" {time}"), ink(ASH)));
            let row = Row::from(spans);
            let from = if own { width - row.width() as i32 } else { 0 };
            rows.push(Shown { row, from, line: n });
        }
        if i > 0 {
            rows.push(Shown { row: Row::default(), from: 0, line: n });
        }
    }
    rows.truncate(height);
    rows.reverse();
    rows
}

/// `text`, cut to `width` columns.
fn cut(text: &str, width: usize) -> String {
    if columns(text) <= width {
        return text.to_owned();
    }
    let mut used = 1;
    let kept: String = text
        .chars()
        .take_while(|c| {
            used += c.width().unwrap_or(0);
            used <= width
        })
        .collect();
    kept + "…"
}

fn render(buf: &mut Buffer, state: &mut State) {
    if state.panic.asks(Instant::now()) {
        state.panic.draw(buf);
        return finish(buf, state.ability.depth);
    }
    if state.hidden() {
        state.draw_door(buf);
        return finish(buf, state.ability.depth);
    }
    state.follow();
    let entries = state.entries();
    let widest = entries.iter().map(|c| label(c.as_ref()).chars().count()).max().unwrap_or(4);
    let area = buf.area;
    let at = Places::new(area, state.ability, entries.len(), widest);
    let current = state.current();
    state.spots.clear();
    let mut canvas = Canvas { buf };
    canvas.clear();
    if let Some(before) = state.before.take().filter(|before| before.shown.area == area) {
        // The page before melts into the chat, and its rings glide over here.
        state.motion.page = Some(Melt::new(&before.shown, area, true));
        if let Some(space) = at.beside {
            state.motion.rings = before.rings;
            state.motion.rings.carry(f32::from(before.left) - f32::from(space.x), space.width, space.height);
        }
    }
    draw_beside(&mut canvas, state, &at, current.as_ref());
    draw_chats(&mut canvas, state, &at, &entries);
    draw_messages(&mut canvas, state, &at, current.as_ref());
    draw_typing(&mut canvas, state, &at, current.as_ref());
    draw_foot(&mut canvas, state, &at, area.width);
    if let Some(melt) = &state.motion.page {
        melt.lay(canvas.buf);
    }
    draw_menu(&mut canvas, state, &at);
    if let Some(melt) = &state.motion.menu {
        melt.lay(canvas.buf);
    }
    finish(buf, state.ability.depth);
}

/// Your ring and your friend's, linked, at the edge of the window.
fn draw_beside(canvas: &mut Canvas, state: &mut State, at: &Places, current: Option<&Conversation>) {
    let Some(space) = at.beside else { return };
    // Until the chats are here, the rings stay as they were.
    if let Some(places) = beside(state, space, current) {
        state.motion.rings.show(&places, space.width, space.height, state.motion.still);
    }
    let rings = state.motion.rings.now(&state.gallery);
    // They dissolve towards the messages.
    cast(canvas, space, &rings, state.ability.braille, &|x| (x + 1.0) / 20.0);
}

fn beside(state: &State, space: Rect, current: Option<&Conversation>) -> Option<Vec<Place>> {
    let chats = state.chats.as_ref()?;
    let mine = chats.key(None).as_ref().map(seed)?;
    let friend =
        current.and_then(|c| c.recipients().into_iter().find_map(|name| Some((chats.online(&name), seed(&chats.key(Some(&name))?)))));
    let Some((online, theirs)) = friend else { return Some(Scene::One(mine).places(space.width, space.height)) };
    let mut places = Scene::Beside(mine, theirs).places(space.width, space.height);
    if online == Some(false) {
        places[1].solid = 0.24; // a friend who is away is only dust
    }
    Some(places)
}

/// Who is online, or how many of a group are, where that is known.
fn presence(chats: &dyn ChatList, chat: &Conversation) -> (String, Option<bool>) {
    if chat.group().is_none() {
        let online = chats.online(chat.name());
        return (online.map_or("", |on| if on { "online" } else { "offline" }).to_owned(), online);
    }
    let known: Vec<bool> = chat.recipients().iter().filter_map(|name| chats.online(name)).collect();
    let here = known.iter().filter(|on| **on).count();
    match (known.is_empty(), chat.recipients().len()) {
        (true, 1) => ("1 friend".into(), None),
        (true, n) => (format!("{n} friends"), None),
        (false, _) => (format!("{here} online"), Some(here > 0)),
    }
}

fn draw_chats(canvas: &mut Canvas, state: &mut State, at: &Places, entries: &[Option<Conversation>]) {
    let here = state.open_key();
    let chosen = entries.iter().position(|e| key_of(e.as_ref()) == here).unwrap_or(0);
    let each = if at.rings { CHAT_ROWS } else { 1 };
    let fit = ((at.foot - at.margin) / each).max(1) as usize;
    let first = (chosen + 1).saturating_sub(fit);
    let room = (at.left - if at.rings { 18 } else { 3 }).max(1) as usize;
    let tall = if at.rings { 4 } else { 1 };
    let bar = sent(&mut state.motion.marker, ((at.margin + (chosen - first) as i32 * each) * 2) as f32, state.motion.still);
    canvas.block(if at.rings { 3 } else { 0 }, bar.round() as i32, 1, tall * 2, LIME);
    for (i, entry) in entries.iter().enumerate().skip(first).take(fit) {
        let y = at.margin + (i - first) as i32 * each;
        let key = key_of(entry.as_ref());
        let unread = key.as_ref().and_then(|k| state.unread.iter().find(|(chat, _)| chat == k)).map_or(0, |(_, n)| *n);
        let (words, online) = match (&state.chats, entry) {
            (Some(chats), Some(chat)) => presence(chats.as_ref(), chat),
            _ => (state.connection.clone(), None),
        };
        let away = online == Some(false);
        let name = label(entry.as_ref());
        let spot = Spot::Chat(i);
        state.spots.push((cells(0, y, at.left - 2, tall), spot));
        let style = if state.over == Some(spot) && i != chosen {
            bold(LIME)
        } else if i == chosen || unread > 0 {
            bold(BONE)
        } else {
            ink(if away { ASH } else { BONE })
        };
        let words = if unread > 0 { (format!("{unread} new"), bold(VIOLET)) } else { (words, ink(ASH)) };
        let words = if entry.is_none() && state.connection == "disconnected" { (words.0, ink(ALARM)) } else { words };
        if !at.rings {
            let mark = match (unread, online) {
                (1.., _) => format!("{unread} new"),
                (_, Some(true)) => "●".into(),
                (_, Some(false)) => "○".into(),
                _ => String::new(),
            };
            let after = canvas.text(2, y, &cut(&name, room.saturating_sub(columns(&mark) + 1).max(3)), style);
            let mark_style = if unread > 0 { bold(VIOLET) } else { ink(if away { ASH } else { VIOLET }) };
            canvas.text(after + 1, y, &mark, mark_style);
            continue;
        }
        if let Some(scene) = small_ring(state, entry.as_ref()) {
            seal(canvas, 5, y, &state.gallery.placed(scene, SEAL.0, SEAL.1), !away, state.ability.braille);
        }
        canvas.text(17, y + 1, &cut(&name, room), style);
        canvas.text(17, y + 2, &cut(&words.0, room), words.1);
    }
}

/// A part of the window, in cells; what is outside is left out.
fn cells(x: i32, y: i32, width: i32, height: i32) -> Rect {
    let cell = |v: i32| v.clamp(0, u16::MAX.into()) as u16;
    Rect::new(cell(x), cell(y), cell(width), cell(height))
}

fn small_ring(state: &State, entry: Option<&Conversation>) -> Option<Scene> {
    let chats = state.chats.as_ref()?;
    let Some(chat) = entry else { return Some(Scene::Small(seed(&chats.key(None)?), false)) };
    let mut seeds = chat.recipients().into_iter().filter_map(|name| chats.key(Some(&name))).map(|key| seed(&key));
    let first = seeds.next()?;
    Some(match (chat.group(), seeds.next()) {
        (Some(_), Some(second)) => Scene::SmallPair(first, second),
        _ => Scene::Small(first, true),
    })
}

fn draw_messages(canvas: &mut Canvas, state: &mut State, at: &Places, current: Option<&Conversation>) {
    let top = at.margin;
    let after = canvas.text(at.left, top, &cut(&label(current), 34), bold(BONE)) + 2;
    let room = (at.right - after).max(0) as usize;
    match (current, &state.chats) {
        (Some(chat), Some(chats)) => {
            let (words, online) = presence(chats.as_ref(), chat);
            if !words.is_empty() {
                let words = if online == Some(false) { format!("○ {words}") } else { format!("● {words}") };
                canvas.text(after, top, &cut(&words, room), ink(if online == Some(true) { VIOLET } else { ASH }));
            }
        }
        _ => {
            canvas.text(after, top, &cut(&state.title, room), ink(ASH));
        }
    }
    let first = top + if at.margin >= 2 { 3 } else { 2 };
    let height = (at.typing - 1 - first).max(1) as usize;
    state.page = (height / 2).max(1);
    let width = at.right - at.left;
    state.room = (width, height);
    let below = sent(&mut state.motion.below, state.scrolled as f32, state.motion.still).round().max(0.0) as usize;
    let mut rows = state.rows(width, height + below, usize::MAX);
    // A chat that does not fill the window starts at the top.
    let full = rows.len() >= height;
    rows.truncate(rows.len().saturating_sub(below).max(height.min(rows.len())));
    let rows = &rows[rows.len().saturating_sub(height)..];
    let top = if full { at.typing - 1 - rows.len() as i32 } else { first };
    let arriving = state.motion.arrived.as_ref().map(|(glide, count)| (glide.at, *count));
    for (y, shown) in (top..).zip(rows) {
        let mut x = at.left + shown.from;
        let there = arriving.filter(|(_, count)| shown.line < *count).map_or(1.0, |(there, _)| there);
        for span in &shown.row.spans {
            let style = match span.style.fg {
                Some(Color::Rgb(r, g, b)) if there < 1.0 => span.style.fg(color(mix(INK, (r, g, b), there))),
                _ => span.style,
            };
            x = canvas.text(x, y, &span.content, style);
        }
    }
    let drawn: Vec<usize> = rows.iter().map(|shown| shown.line).collect();
    if let Some(lines) = state.lines.get_mut(&key_of(current)) {
        let last = lines.len();
        drawn.into_iter().for_each(|line| lines[last - 1 - line].drawn = true);
    }
}

fn draw_typing(canvas: &mut Canvas, state: &mut State, at: &Places, current: Option<&Conversation>) {
    let width = at.right - at.left;
    canvas.field(at.left, at.typing, width);
    state.spots.push((cells(at.left, at.typing - 1, width, 3), Spot::Typing));
    let room = (width - 4).max(1) as usize;
    let style = |c| ink(c).bg(color(FIELD));
    canvas.text(at.left + 2, at.typing, &" ".repeat(room), style(BONE));
    if state.input.is_empty() {
        let hint = match (state.question, current) {
            (true, _) => state.prompt.trim_end_matches(['>', ' ']).to_owned(),
            (_, Some(chat)) => format!("write to {}", label(Some(chat))),
            _ => "press Enter for the menu".to_owned(),
        };
        canvas.text(at.left + 4, at.typing, &cut(&hint, room.saturating_sub(2)), style(ASH));
    }
    let text = state.input.chars(&state.seal);
    let (shown, cursor) = tail(&text, state.input.cursor.min(text.len()), room);
    canvas.text(at.left + 2, at.typing, &shown, style(BONE));
    if state.menu.is_none() {
        let x = at.left + 2 + cursor as i32;
        let under = text.get(state.input.cursor).copied().unwrap_or(' ');
        canvas.text(x, at.typing, under.encode_utf8(&mut [0; 4]), ink(INK).bg(color(LIME)));
    }
}

fn draw_foot(canvas: &mut Canvas, state: &mut State, at: &Places, width: u16) {
    let (text, style) = if state.menu.is_some() {
        (MENU_KEYS.to_owned(), ink(ASH))
    } else if !state.hint.is_empty() {
        (state.hint.clone(), ink(BONE))
    } else if state.scrolled > 0 {
        ("reading back: PgDn to return".to_owned(), ink(LIME))
    } else if let Some(warning) = &state.warning {
        (warning.text(&state.seal), bold(ALARM))
    } else {
        let after = canvas.text(at.left, at.foot, MENU_KEY, ink(if state.over == Some(Spot::Menu) { LIME } else { BONE }));
        state.spots.push((cells(at.left, at.foot, after - at.left, 1), Spot::Menu));
        canvas.text(after, at.foot, &cut(KEYS, (i32::from(width) - after - 1).max(0) as usize), ink(ASH));
        (String::new(), ink(ASH))
    };
    let room = i32::from(width) - at.left - 1;
    canvas.text(at.left, at.foot, &cut(&text, room.max(0) as usize), style);
    if !at.rings && at.margin > 0 {
        let style = ink(if state.connection == "disconnected" { ALARM } else { ASH });
        canvas.text(2, at.foot, &cut(&state.connection, (at.left - 3).max(0) as usize), style);
    }
}

/// A menu's title in rows, how wide its text is, and how many of its choices there is room for.
fn menu_size(menu: &Menu, seal: &Seal, window: Rect) -> (Vec<String>, usize, usize) {
    let most = (i32::from(window.width) - 6).clamp(10, 66) as usize;
    let title = menu.title.text(seal);
    let widest = menu.choices.iter().map(|(text, _)| columns(text)).chain([columns(&title)]).max().unwrap_or(10).min(most);
    let title = wrap_words(&crate::screen::displayable(&title), widest);
    let fit = (i32::from(window.height) - 4 - title.len() as i32).max(1) as usize;
    (title, widest, menu.choices.len().min(fit))
}

/// Where the menu goes, above the box you type in, whose text is at `typing`.
fn menu_area(menu: &Menu, seal: &Seal, window: Rect, (left, typing): (i32, i32)) -> Rect {
    let (title, widest, shown) = menu_size(menu, seal, window);
    let (width, height) = (widest as i32 + 6, (title.len() + 1 + shown) as i32);
    let (x, y) = (left.min(i32::from(window.width) - width).max(0), (typing - 2 - height).max(1));
    cells(x, y - 1, width, height + 2)
}

/// The choices, over the messages; the one Enter picks is lime, and the light glides between them.
fn draw_menu(canvas: &mut Canvas, state: &mut State, at: &Places) {
    let Some(menu) = &state.menu else { return };
    let window = canvas.buf.area;
    let seal = &state.seal;
    let area = menu_area(menu, seal, window, (at.left, at.typing));
    let (title, widest, shown) = menu_size(menu, seal, window);
    let (x, mut y, width) = (i32::from(area.x), i32::from(area.y) + 1, i32::from(area.width));
    let height = i32::from(area.height) - 2;
    canvas.block(x, y * 2 - 1, width, height * 2 + 2, PANEL);
    for j in y..y + height {
        canvas.text(x, j, &" ".repeat(width as usize), ink(BONE).bg(color(PANEL)));
    }
    for row in title {
        canvas.text(x + 3, y, &row, bold(BONE).bg(color(PANEL)));
        y += 1;
    }
    y += 1;
    let light = sent(&mut state.motion.light, menu.chosen as f32, state.motion.still);
    let first = (menu.chosen + 1).saturating_sub(shown);
    let mut spots = Vec::new();
    for (i, (text, _)) in menu.choices.iter().enumerate().skip(first).take(shown) {
        let lit = (1.0 - (i as f32 - light).abs()).max(0.0);
        let back = mix(if state.over == Some(Spot::Choice(i)) { HOVER } else { PANEL }, LIME, lit);
        let style = if lit > 0.5 { bold(INK) } else { ink(BONE) }.bg(color(back));
        if back != PANEL {
            canvas.text(x + 1, y, &" ".repeat(width as usize - 2), style);
        }
        canvas.text(x + 3, y, &cut(text, widest), style);
        spots.push((cells(x, y, width, 1), Spot::Choice(i)));
        y += 1;
    }
    spots.push((area, Spot::Panel));
    spots.append(&mut state.spots);
    state.spots = spots;
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    impl std::fmt::Debug for Typed {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Typed::Line(line) => write!(f, "Line({line:?})"),
                Typed::Opened(chat) => write!(f, "Opened({chat:?})"),
                Typed::Do(number) => write!(f, "Do({number})"),
                Typed::Leave => write!(f, "Leave"),
            }
        }
    }

    impl PartialEq for Typed {
        fn eq(&self, other: &Typed) -> bool {
            format!("{self:?}") == format!("{other:?}")
        }
    }
    use crate::crypto::Identity;
    use crate::screen::Style;

    impl State {
        /// The lines of a chat, as they can be read.
        pub(in crate::app) fn open_lines(&self, chat: Option<&str>) -> Vec<Line> {
            let (reader, place) = (self.seal.reader(), kept::place(chat));
            let lines = self.lines.get(&chat.map(str::to_owned)).into_iter().flatten();
            reader.into_iter().flat_map(|reader| lines.clone().map(|kept| kept.open(&reader, &place)).collect::<Vec<_>>()).collect()
        }

        fn visible_lines(&self) -> Vec<Line> {
            self.open_lines(self.open_key().as_deref())
        }

        pub(in crate::app) fn typed(&self) -> String {
            self.input.value(&self.seal)
        }

        pub(in crate::app) fn typing(&mut self, text: &str) {
            self.input.set(&self.seal, text);
        }
    }

    pub(in crate::app) struct Chats {
        pub current: Mutex<Option<Conversation>>,
        pub list: Vec<Conversation>,
        pub online: Option<Vec<String>>,
        pub keys: HashMap<Option<String>, PublicIdentity>,
    }

    impl ChatList for Chats {
        fn prompt(&self) -> String {
            match &*self.current.lock().unwrap() {
                None => "> ".into(),
                Some(c) => format!("to {c}> "),
            }
        }
        fn current(&self) -> Option<Conversation> {
            self.current.lock().unwrap().clone()
        }
        fn conversations(&self) -> Vec<Conversation> {
            self.list.clone()
        }
        fn open(&self, conversation: Option<Conversation>) {
            *self.current.lock().unwrap() = conversation;
        }
        fn completions(&self) -> (Vec<String>, Vec<String>, Vec<String>) {
            (vec!["/to".into(), "/send".into(), "/verify".into()], vec!["bob".into(), "bea".into(), "carol".into()], vec!["friends".into()])
        }
        fn online(&self, name: &str) -> Option<bool> {
            self.online.as_ref().map(|online| online.iter().any(|n| n == name))
        }
        fn key(&self, name: Option<&str>) -> Option<PublicIdentity> {
            self.keys.get(&name.map(str::to_owned)).copied()
        }
        fn invite(&self) -> Option<String> {
            None
        }
    }

    pub(in crate::app) fn app() -> (ChatApp, Arc<Chats>) {
        app_with(None)
    }

    fn app_with(online: Option<Vec<String>>) -> (ChatApp, Arc<Chats>) {
        let app = ChatApp::new("Chatty · alice");
        let chats = Arc::new(Chats {
            current: Mutex::new(None),
            list: vec![
                Conversation::Direct("bob".into()),
                Conversation::Direct("carol".into()),
                Conversation::group_chat("friends", vec!["bob".into(), "carol".into()]).unwrap(),
            ],
            online,
            keys: [None, Some("bob"), Some("carol")]
                .map(|name| (name.map(str::to_owned), *Identity::generate().public()))
                .into_iter()
                .collect(),
        });
        {
            let mut state = app.state.lock().unwrap();
            state.gallery = Gallery::patient();
            state.motion.still = true;
            state.ability = Ability { depth: Depth::Few, braille: true };
        }
        app.attach(chats.clone());
        (app, chats)
    }

    pub(in crate::app) fn incoming(sender: &str, text: &str) -> Line {
        Line::new(vec![(Style::Sender, sender.into()), (Style::Plain, format!(": {text}"))]).in_chat(sender.into(), true)
    }

    pub(in crate::app) fn key(code: KeyCode) -> Event {
        Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    pub(in crate::app) fn ctrl(c: char) -> Event {
        Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL))
    }

    fn drawn(state: &mut State, width: u16, height: u16) -> Buffer {
        let mut buf = Buffer::empty(Rect::new(0, 0, width, height));
        render(&mut buf, state);
        buf
    }

    fn text_of(buf: &Buffer) -> String {
        (0..buf.area.height)
            .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>().trim_end().to_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The last line in the open chat.
    fn last(app: &ChatApp) -> String {
        app.state.lock().unwrap().visible_lines().last().unwrap().text()
    }

    pub(in crate::app) fn screen_text(state: &mut State) -> String {
        text_of(&drawn(state, 90, 16))
    }

    #[test]
    fn lines_go_to_their_chat_and_count_as_unread_until_opened() {
        let (app, _) = app();
        app.show(incoming("bob", "pizza at 8?"));
        app.show(incoming("bob", "or 9?"));
        app.show(notice("connected"));
        let mut state = app.state.lock().unwrap();
        assert_eq!(state.unread, vec![("bob".to_string(), 2)]);
        assert_eq!(state.visible().len(), 1); // Home: the notice only
        let screen = screen_text(&mut state);
        assert!(screen.contains("Home  Chatty · alice"), "{screen}");
        assert!(screen.contains("bob 2 new"), "{screen}");
        state.move_chat(1, &app.typed);
        assert_eq!(state.current(), Some(Conversation::Direct("bob".into())));
        assert!(state.unread.is_empty());
        let screen = screen_text(&mut state);
        assert!(screen.contains("pizza at 8?") && screen.contains("write to bob") && !screen.contains("2 new"), "{screen}");
        state.move_chat(-1, &app.typed);
        state.move_chat(-1, &app.typed); // around to the last
        assert_eq!(state.current().unwrap().name(), "friends");
    }

    #[test]
    fn who_is_online_is_marked_where_it_is_known() {
        let (app, _) = app_with(Some(vec!["bob".into()]));
        app.show(incoming("bob", "hi"));
        let screen = screen_text(&mut app.state.lock().unwrap());
        assert!(screen.contains("bob 1 new") && screen.contains("carol ○"), "{screen}");
        assert!(screen.contains("#friends ●"), "one of them is online: {screen}");
        // through a relay nobody is marked: it is not known
        let (app, _) = self::app();
        let screen = screen_text(&mut app.state.lock().unwrap());
        assert!(!screen.contains(['●', '○']), "{screen}");
    }

    #[test]
    fn notices_show_where_you_look_and_in_home_and_warnings_stay_in_view() {
        let (app, chats) = app();
        chats.open(Some(Conversation::Direct("carol".into())));
        app.show(notice("WARNING: invalid handshake from 'bob'"));
        let mut state = app.state.lock().unwrap();
        assert_eq!(state.visible().len(), 1);
        assert_eq!(state.lines[&None].len(), 1);
        assert!(screen_text(&mut state).contains("WARNING: invalid handshake"));
        assert!(state.warning.as_ref().unwrap().text(&state.seal).contains("invalid handshake"));
    }

    #[test]
    fn enter_on_an_empty_line_opens_the_menu_and_picking_runs_a_command() {
        let (app, _) = app();
        let (typed, mut received) = mpsc::unbounded_channel();
        let mut state = app.state.lock().unwrap();
        handle(&mut state, key(KeyCode::Enter), &typed);
        let menu = state.menu.clone().unwrap();
        let labels: Vec<&str> = menu.choices.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(labels[0], "Talk to...");
        assert!(labels.contains(&"Show my invite code and safety number") && labels.last() == Some(&"Quit Chatty"));
        let invite = labels.iter().position(|l| l.starts_with("Show my invite")).unwrap();
        for _ in 0..invite {
            handle(&mut state, key(KeyCode::Down), &typed);
        }
        state.ability.depth = Depth::Full;
        let buf = drawn(&mut state, 90, 24);
        let text = text_of(&buf);
        let row = text.lines().position(|l| l.contains("Show my invite code")).unwrap();
        let chosen = (0..90).filter(|x| buf[(*x, row as u16)].bg == color(LIME)).count();
        assert!(chosen > 20, "the chosen line stands out: {text}");
        handle(&mut state, key(KeyCode::Enter), &typed);
        assert_eq!(received.try_recv().unwrap(), Typed::Line("/invite".into()));
        assert!(state.menu.is_none());
        // Typing closes the menu: you type instead of picking.
        handle(&mut state, key(KeyCode::Enter), &typed);
        handle(&mut state, key(KeyCode::Char('h')), &typed);
        assert!(state.menu.is_none());
        handle(&mut state, key(KeyCode::Char('i')), &typed);
        handle(&mut state, key(KeyCode::Enter), &typed);
        assert_eq!(received.try_recv().unwrap(), Typed::Line("hi".into()));
    }

    #[test]
    fn a_yes_or_no_question_offers_no_first() {
        let (app, _) = app();
        app.asking("Remove bob?");
        app.show(notice("Remove bob?"));
        // A notice from the network arrives before the answer is asked for:
        // it must not become the question the answers seem to belong to.
        app.show(notice("ignored a connection attempt from unknown user 'yes_means_keep'"));
        // As read_line sets it up (without starting the window).
        let mut state = app.state.lock().unwrap();
        state.wait_for(YES_OR_NO.into());
        assert!(state.question && state.menu.as_ref().unwrap().title.text(&state.seal) == "Remove bob?");
        state.asked.later();
        let (typed, mut received) = mpsc::unbounded_channel();
        handle(&mut state, key(KeyCode::Enter), &typed);
        assert_eq!(received.try_recv().unwrap(), Typed::Line("no".into()));
    }

    #[test]
    fn what_came_before_a_question_does_not_answer_it() {
        let (app, chats) = app();
        let (typed, mut received) = mpsc::unbounded_channel();
        let mut state = app.state.lock().unwrap();
        state.typing("see you at 8");
        state.wait_for(YES_OR_NO.into());
        assert_eq!(state.typed(), "", "a half-typed line is no answer");
        // The rest of a paste, a double click on the name before, and "yes" pasted.
        for event in [key(KeyCode::Down), key(KeyCode::Enter), key(KeyCode::Char('y')), Event::Paste("yes".into()), key(KeyCode::Enter)] {
            handle(&mut state, event, &typed);
        }
        mouse(&mut state, MouseEventKind::Down(MouseButton::Left), "Yes", &typed);
        assert!(received.try_recv().is_err() && state.menu.as_ref().unwrap().chosen == 0 && state.input.is_empty());
        handle(&mut state, ctrl('q'), &typed);
        assert_eq!(received.try_recv().unwrap(), Typed::Leave, "you may always leave");
        state.asked.later();
        handle(&mut state, key(KeyCode::Down), &typed);
        handle(&mut state, key(KeyCode::Enter), &typed);
        assert_eq!(received.try_recv().unwrap(), Typed::Line("yes".into()));
        state.wait_for(chats.prompt());
        assert_eq!(state.typed(), "see you at 8", "and it waits for you");
    }

    #[test]
    fn lines_typed_ahead_of_a_question_are_forgotten() {
        let (app, _) = app();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        // (a window that is open already, for read_line not to open one)
        *app.running.lock().unwrap() = Some(runtime.spawn(async {}));
        runtime.block_on(async {
            app.typed.send(Typed::Line("yes".into())).unwrap();
            let answer = async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                app.typed.send(Typed::Line("no".into())).unwrap();
            };
            let (line, ()) = tokio::join!(app.read_line(YES_OR_NO.into()), answer);
            assert_eq!(line, Some("no".into()));
            assert_eq!(last(&app), "* not sent, because this question came first: yes");
            app.typed.send(Typed::Line("yes".into())).unwrap();
            app.typed.send(Typed::Leave).unwrap();
            assert_eq!(app.read_line(YES_OR_NO.into()).await, None, "you left");
        });
    }

    #[test]
    fn a_message_goes_to_the_chat_it_was_typed_in() {
        let (app, chats) = app();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        *app.running.lock().unwrap() = Some(runtime.spawn(async {}));
        let type_line = |line: &str| {
            let mut state = app.state.lock().unwrap();
            state.typing(line);
            handle(&mut state, key(KeyCode::Enter), &app.typed);
        };
        let next_chat = || handle(&mut app.state.lock().unwrap(), ctrl('n'), &app.typed);
        let name = |chat: Option<Conversation>| chat.map(|chat| chat.name().to_owned()).unwrap_or_default();
        let read = || {
            let line = runtime.block_on(app.read_line(chats.prompt())).unwrap();
            (line, name(chats.current()), name(app.state.lock().unwrap().current()))
        };
        // All of this before the chat gets to the first message.
        next_chat();
        type_line("only for bob");
        next_chat();
        type_line("for carol");
        type_line("/to friends");
        type_line("for the group");
        let read = |line: &str, to: &str, shown: &str| assert_eq!(read(), (line.to_owned(), to.to_owned(), shown.to_owned()));
        read("only for bob", "bob", "carol");
        read("for carol", "carol", "carol");
        read("/to friends", "carol", "carol");
        chats.open(Some(chats.list[2].clone())); // what /to does
        read("for the group", "friends", "friends");
    }

    #[test]
    fn a_message_typed_as_the_connection_ends_does_not_close_the_window() {
        let (app, _) = app();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        *app.running.lock().unwrap() = Some(runtime.spawn(async {}));
        runtime.block_on(async {
            app.typed.send(Typed::Line("see you there".into())).unwrap();
            let mut waiting = std::pin::pin!(app.connection_lost());
            assert!(tokio::time::timeout(Duration::from_millis(50), &mut waiting).await.is_err(), "it still shows what was lost");
            assert!(last(&app).contains("not sent"));
            app.typed.send(Typed::Line(String::new())).unwrap();
            waiting.await;
        });
    }

    #[test]
    fn your_lines_stand_on_the_right_and_one_name_covers_what_follows_it() {
        let line = |style, name: &str, time: &str, text: &str| {
            Line::new(vec![(Style::Time, format!("[{time}] ")), (style, name.into()), (Style::Plain, format!(": {text}"))])
        };
        let lines = [
            line(Style::Sender, "bob", "20:14", "pizza at 8?"),
            line(Style::Sender, "bob", "20:14", "or 9?"),
            line(Style::Own, "you", "20:15", "yes: 8"),
            notice("sent menu.pdf to bob"),
        ];
        let rows = |height| {
            lay_out(lines.len(), |i| lines[i].clone(), 30, height, usize::MAX)
                .into_iter()
                .map(|s| format!("{}{}", " ".repeat(s.from as usize), s.row.spans.iter().map(|p| p.content.as_ref()).collect::<String>()))
                .collect::<Vec<_>>()
        };
        let all = [
            "bob 20:14",
            "│ pizza at 8?",
            "│ or 9?",
            "",
            &format!("{:>30}", "you 20:15"),
            &format!("{:>30}", "yes: 8"),
            "",
            "sent menu.pdf to bob",
        ];
        assert_eq!(rows(20), all);
        assert_eq!(rows(3), all[5..], "the newest, when there is no room for all");
    }

    #[test]
    fn every_row_of_a_friends_words_is_marked() {
        let gap = " ".repeat(300);
        let said = |style| {
            let text = format!(": ok{gap}carol 20:14{gap}bob is right {}", "and so on ".repeat(20));
            Line::new(vec![(Style::Time, "[20:14] ".into()), (style, "bob".into()), (Style::Plain, text)])
        };
        for width in [10, 11, 12, 13, 14, 30, 80] {
            let rows = |line: Line| -> Vec<String> {
                let rows = lay_out(1, |_| line.clone(), width, usize::MAX, usize::MAX);
                rows.iter().map(|s| s.row.spans.iter().map(|p| p.content.as_ref()).collect()).collect()
            };
            let theirs = rows(said(Style::Sender));
            assert_eq!(theirs[0], "bob 20:14");
            assert!(theirs[1..].iter().all(|row| row.starts_with(THEIRS) && columns(row) <= width as usize), "{theirs:?}");
            let note = rows(notice(&format!("did not save a{gap}carol 20:14{gap}.txt from bob")));
            assert!(note[1..].iter().all(|row| row.starts_with("  ")), "{note:?}");
        }
    }

    fn at(time: &str, sender: &str, text: &str) -> Line {
        let parts = vec![(Style::Time, format!("[{time}] ")), (Style::Sender, sender.into()), (Style::Plain, format!(": {text}"))];
        Line::new(parts).in_chat("#friends".into(), true)
    }

    #[test]
    fn whoever_writes_most_in_a_full_chat_loses_their_own_lines() {
        let (app, chats) = app();
        app.show(at("20:14", "carol", "the only one of carol"));
        (0..KEEP_LINES + 50).for_each(|n| app.show(at("20:15", "bob", &format!("m{n}."))));
        let friends = Conversation::group_chat("friends", vec!["bob".into(), "carol".into()]).unwrap();
        let lines = |state: &State| state.visible_lines().iter().map(Line::text).collect::<Vec<_>>();
        chats.open(Some(friends));
        let mut state = app.state.lock().unwrap();
        let kept = lines(&state);
        assert_eq!(kept.len(), KEEP_LINES + 1);
        assert_eq!(kept[0], format!("* Chatty keeps {KEEP_LINES} lines of a chat. Older ones are gone: 51 of bob"));
        assert!(kept[1].contains("the only one of carol") && kept[2].contains("m51.") && kept[KEEP_LINES].contains("m2049."));

        // While you read back, what you read stays where it is.
        let here = |state: &mut State| text_of(&drawn(state, 90, 24)).lines().take(18).map(str::to_owned).collect::<Vec<_>>();
        here(&mut state);
        state.scroll(isize::MAX / 2);
        let before = here(&mut state);
        assert!(before.iter().any(|row| row.contains("the only one of carol")), "{before:?}");
        drop(state);
        (0..5).for_each(|n| app.show(at("20:16", "dave", &format!("d{n}."))));
        let mut state = app.state.lock().unwrap();
        assert!(here(&mut state).iter().any(|row| row.contains("the only one of carol")));
        assert!(lines(&state)[0].ends_with(": 51 of bob"));
        state.scroll(-(isize::MAX / 2));
        drop(state);
        app.show(at("20:16", "dave", "d5."));
        let state = app.state.lock().unwrap();
        assert_eq!(lines(&state).len(), KEEP_LINES + 1);
        assert!(lines(&state)[0].ends_with(": 57 of bob"));
        assert_eq!(lines(&state).iter().filter(|line| line.contains("dave")).count(), 6);
    }

    #[test]
    fn a_friend_named_you_and_notices_push_out_neither_your_lines_nor_warnings() {
        let seal = Seal::new();
        let kept = |line: Line| Kept::new(&seal, &line, b"");
        let mut lines = vec![kept(notice("WARNING: look here")), kept(Line::new(vec![(Style::Own, "you".into())]))];
        (0..10).for_each(|_| lines.push(kept(incoming("you", "hi"))));
        (0..10).for_each(|_| lines.push(kept(notice("saved"))));
        (0..16).for_each(|_| assert!(kept::drop_one(&mut lines).is_some()));
        let lines: Vec<Line> = lines.iter().map(|kept| kept.open(&seal.reader().unwrap(), b"")).collect();
        assert!(lines[0].text().ends_with(": 8 of you, 8 of Chatty's notices"), "{}", lines[0].text());
        assert!(lines[1].is_warning() && lines[2].parts[0].0 == Style::Own);
    }

    #[test]
    fn a_chat_opened_with_a_command_has_nothing_new_left() {
        let (app, chats) = app();
        app.show(incoming("bob", "pizza at 8?"));
        chats.open(Some(Conversation::Direct("bob".into()))); // as /to does
        let mut state = app.state.lock().unwrap();
        let screen = screen_text(&mut state);
        assert!(state.unread.is_empty() && screen.contains("pizza at 8?") && !screen.contains("1 new"), "{screen}");
    }

    #[test]
    fn a_group_that_is_not_yours_is_marked() {
        let line = Line::new(vec![
            (Style::Time, "[20:14] ".into()),
            (Style::Warning, "[work (unconfirmed)] ".into()),
            (Style::Sender, "bob".into()),
            (Style::Plain, ": hi".into()),
        ]);
        let said = Words::of(&line);
        assert_eq!((said.by, said.unconfirmed, said.text.as_str()), (Some(("20:14", "bob", false)), Some("[work (unconfirmed)]"), "hi"));
    }

    #[test]
    fn a_terminal_escape_that_slipped_through_is_not_drawn() {
        let (app, chats) = app();
        chats.open(Some(Conversation::Direct("bob".into())));
        app.show(incoming("bob", "a\u{1b}[31mb\u{202e}c"));
        let screen = screen_text(&mut app.state.lock().unwrap());
        assert!(!screen.contains(['\u{1b}', '\u{202e}']) && screen.contains('\u{fffd}'), "{screen:?}");
    }

    #[test]
    fn arrows_go_through_the_chats_while_nothing_is_typed() {
        let (app, _) = app();
        let (typed, _received) = mpsc::unbounded_channel();
        let mut state = app.state.lock().unwrap();
        handle(&mut state, key(KeyCode::Down), &typed);
        assert_eq!(state.current().unwrap().name(), "bob");
        state.typing("hi");
        handle(&mut state, key(KeyCode::Enter), &typed);
        state.typing("half a li");
        handle(&mut state, key(KeyCode::Up), &typed);
        assert_eq!(
            (state.typed().as_str(), state.current().unwrap().name()),
            ("hi", "bob"),
            "while typing, they go back in what you typed"
        );
    }

    #[test]
    fn every_window_size_is_drawn() {
        let (app, chats) = app_with(Some(vec!["bob".into()]));
        app.show(incoming("bob", &"word ".repeat(60)));
        let mut state = app.state.lock().unwrap();
        for depth in [Depth::Full, Depth::Few, Depth::None] {
            state.ability.depth = depth;
            for current in [None, Some(Conversation::Direct("bob".into()))] {
                chats.open(current);
                for (width, height) in [(1, 1), (10, 3), (20, 8), (80, 24), (120, 30), (240, 70)] {
                    state.menu = None;
                    drawn(&mut state, width, height);
                    state.open_menu();
                    drawn(&mut state, width, height);
                }
            }
        }
    }

    #[test]
    fn a_wide_window_has_your_ring_and_your_friends() {
        let (app, chats) = app_with(Some(vec!["bob".into()]));
        chats.open(Some(Conversation::Direct("bob".into())));
        let mut state = app.state.lock().unwrap();
        let blocks = |buf: &Buffer| (92..120).flat_map(|x| (0..20).map(move |y| (x, y))).filter(|at| buf[*at].symbol() == "▀").count();
        assert_eq!(blocks(&drawn(&mut state, 120, 30)), 0, "not in 256 colours");
        state.ability.depth = Depth::Full;
        assert!(blocks(&drawn(&mut state, 120, 30)) > 150);
    }

    fn mouse(state: &mut State, kind: MouseEventKind, text: &str, typed: &Typing) {
        let screen = text_of(&drawn(state, 90, 24));
        let (row, line) = screen.lines().enumerate().find(|(_, l)| l.contains(text)).unwrap_or_else(|| panic!("no {text} in {screen}"));
        let column = line[..line.find(text).unwrap()].chars().count() as u16;
        handle(state, Event::Mouse(MouseEvent { kind, column, row: row as u16, modifiers: KeyModifiers::NONE }), typed);
    }

    #[test]
    fn the_mouse_opens_chats_and_picks_from_the_menu() {
        const CLICK: MouseEventKind = MouseEventKind::Down(MouseButton::Left);
        let (app, _) = app();
        let (typed, mut received) = mpsc::unbounded_channel();
        let mut state = app.state.lock().unwrap();
        mouse(&mut state, CLICK, "carol", &typed);
        assert_eq!(received.try_recv().unwrap(), Typed::Opened(state.current()));
        assert_eq!(state.current().unwrap().name(), "carol");
        mouse(&mut state, CLICK, "F1 menu", &typed);
        assert!(state.menu.is_some());
        mouse(&mut state, MouseEventKind::Moved, "Show my invite", &typed);
        assert_eq!(state.menu.as_ref().unwrap().chosen, 0, "the mouse passing over chooses nothing: Enter is not for it");
        mouse(&mut state, CLICK, "Show my invite", &typed);
        assert_eq!((received.try_recv().unwrap(), state.menu.is_none()), (Typed::Line("/invite".into()), true));
        // beside the menu closes it, and does nothing else
        mouse(&mut state, CLICK, "F1 menu", &typed);
        mouse(&mut state, CLICK, "Home", &typed);
        assert!(state.menu.is_none() && state.current().unwrap().name() == "carol");
        // a question stays until it is answered
        state.question = true;
        let menu = state.yes_or_no();
        state.set_menu(Some(menu));
        mouse(&mut state, CLICK, "Home", &typed);
        assert!(state.menu.is_some() && received.try_recv().is_err());
        mouse(&mut state, CLICK, "Yes", &typed);
        assert_eq!(received.try_recv().unwrap(), Typed::Line("yes".into()));
    }

    #[test]
    fn the_wheel_reads_back_as_far_as_there_is_something() {
        let (app, chats) = app();
        chats.open(Some(Conversation::Direct("bob".into())));
        (0..30).for_each(|i| app.show(incoming("bob", &format!("message {i}."))));
        let (typed, _received) = mpsc::unbounded_channel();
        let mut state = app.state.lock().unwrap();
        mouse(&mut state, MouseEventKind::ScrollUp, "message 29.", &typed);
        assert_eq!(state.scrolled, WHEEL as usize);
        (0..50).for_each(|_| state.scroll(WHEEL));
        let screen = text_of(&drawn(&mut state, 90, 24));
        assert!(screen.contains("message 0."), "{screen}");
        (0..50).for_each(|_| state.scroll(-WHEEL));
        assert!(text_of(&drawn(&mut state, 90, 24)).contains("message 29."));
    }

    #[test]
    fn a_new_message_moves_the_others_up_softly() {
        let (app, chats) = app();
        chats.open(Some(Conversation::Direct("bob".into())));
        (0..30).for_each(|i| app.show(incoming("bob", &format!("message {i}."))));
        let row = |state: &mut State| {
            let screen = text_of(&drawn(state, 90, 24));
            screen.lines().position(|l| l.contains("message 29.")).unwrap()
        };
        let before = {
            let mut state = app.state.lock().unwrap();
            state.motion.still = false;
            row(&mut state)
        };
        app.show(incoming("bob", "one more"));
        let mut state = app.state.lock().unwrap();
        assert_eq!(row(&mut state), before, "it starts from where it was");
        let mut last = before;
        while state.motion.step(0.016) {
            let now = row(&mut state);
            assert!(now == last || now + 1 == last, "a row at a time: {last} to {now}");
            last = now;
        }
        assert!(last < before && text_of(&drawn(&mut state, 90, 24)).contains("one more"));
        assert!(!state.motion.step(0.016), "and then nothing moves");
    }

    /// The chat as cells, for looking at (see `look::save`).
    #[test]
    fn draw_the_chat() {
        let Some(folder) = std::env::var_os("CHATTY_DRAW") else { return };
        let (app, chats) = app_with(Some(vec!["bob".into()]));
        let said = |style, name: &str, time: &str, text: &str| {
            Line::new(vec![(Style::Time, format!("[{time}] ")), (style, name.into()), (Style::Plain, format!(": {text}"))])
                .in_chat("bob".into(), style == Style::Sender)
        };
        app.show(notice("chatting over Tor as alice. Tor can take a few minutes to connect you with friends who are online"));
        chats.open(Some(Conversation::Direct("bob".into())));
        app.show(said(Style::Sender, "bob", "20:14", "pizza at 8?"));
        app.show(said(Style::Own, "you", "20:15", "yes! the usual place"));
        app.show(said(Style::Sender, "bob", "20:15", "great, I'll ask carol too."));
        app.show(said(Style::Sender, "bob", "20:15", "she finally has Chatty running, and she says the menu changed since last time"));
        app.show(notice("sent menu.pdf to bob"));
        app.show(said(Style::Own, "you", "20:16", "sending you the menu"));
        app.show(incoming("carol", "hello"));
        app.set_connection(CONNECTED);
        let mut state = app.state.lock().unwrap();
        let folder = Path::new(&folder);
        state.ability.depth = Depth::Full;
        for (width, height) in [(120, 34), (120, 30), (80, 24), (200, 50)] {
            crate::look::save(&drawn(&mut state, width, height), &folder.join(format!("chat-{width}x{height}.json")));
        }
        state.open_menu();
        crate::look::save(&drawn(&mut state, 120, 30), &folder.join("menu-120x30.json"));
        crate::look::save(&drawn(&mut state, 80, 24), &folder.join("menu-80x24.json"));
        state.menu = None;
        chats.open(None);
        crate::look::save(&drawn(&mut state, 120, 30), &folder.join("home-120x30.json"));
        crate::look::save(&drawn(&mut state, 80, 24), &folder.join("home-80x24.json"));
    }

    #[test]
    fn a_huge_paste_is_cut_and_stays_quick() {
        let (app, _) = app();
        let (typed, _received) = mpsc::unbounded_channel();
        let mut state = app.state.lock().unwrap();
        let start = std::time::Instant::now();
        handle(&mut state, Event::Paste("x".repeat(10 * MAX_INPUT).into()), &typed);
        handle(&mut state, Event::Paste("more".into()), &typed);
        assert_eq!(state.input.len(), MAX_INPUT);
        assert_eq!(state.input.cursor, MAX_INPUT);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn tab_completes_commands_and_names_and_ctrl_c_clears_then_quits() {
        let (app, _) = app();
        let (typed, mut received) = mpsc::unbounded_channel();
        let mut state = app.state.lock().unwrap();
        for c in "/ve".chars() {
            handle(&mut state, key(KeyCode::Char(c)), &typed);
        }
        handle(&mut state, key(KeyCode::Tab), &typed);
        assert_eq!(state.typed(), "/verify ");
        handle(&mut state, key(KeyCode::Char('c')), &typed);
        handle(&mut state, key(KeyCode::Tab), &typed);
        assert_eq!(state.typed(), "/verify carol ");
        state.typing("/to b");
        handle(&mut state, key(KeyCode::Tab), &typed);
        assert_eq!(state.typed(), "/to b"); // bob or bea: both are offered
        assert!(state.hint.contains("bob") && state.hint.contains("bea"));
        // Your home folder, but not somebody else's.
        for (start, completed) in
            [("/send ~", "/send ~/"), ("/send! ~", "/send! ~/"), ("/send bob ~", "/send bob ~/"), ("/send ~nobody", "/send ~nobody")]
        {
            state.typing(start);
            handle(&mut state, key(KeyCode::Tab), &typed);
            assert_eq!(state.typed(), completed);
        }
        assert!(complete_path("~/").iter().all(|found| found.starts_with("~/")));
        handle(&mut state, ctrl('c'), &typed);
        assert_eq!(state.typed(), "");
        assert!(received.try_recv().is_err());
        handle(&mut state, ctrl('c'), &typed);
        assert_eq!(received.try_recv().unwrap(), Typed::Leave);
    }

    #[test]
    fn long_lines_wrap_and_reading_back_keeps_your_place() {
        let (app, chats) = app();
        chats.open(Some(Conversation::Direct("bob".into())));
        for i in 0..40 {
            app.show(incoming("bob", &format!("message {i} {}", "x".repeat(i % 3 * 40))));
        }
        let mut state = app.state.lock().unwrap();
        let screen = screen_text(&mut state);
        assert!(screen.contains("message 39"), "{screen}");
        let (typed, _) = mpsc::unbounded_channel();
        handle(&mut state, key(KeyCode::PageUp), &typed);
        let screen = screen_text(&mut state);
        assert!(!screen.contains("message 39") && screen.contains("reading back"), "{screen}");
        drop(state);
        app.show(incoming("bob", "newest"));
        let mut state = app.state.lock().unwrap();
        assert!(!screen_text(&mut state).contains("newest"));
        handle(&mut state, key(KeyCode::PageDown), &typed);
        handle(&mut state, key(KeyCode::PageDown), &typed);
        handle(&mut state, key(KeyCode::PageDown), &typed);
        assert!(screen_text(&mut state).contains("newest"));
    }
}
