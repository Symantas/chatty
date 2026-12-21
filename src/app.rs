// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The chat app: a full-screen window for a person at a terminal.
//!
//! ```text
//!  Chatty · alice · relay 84.15.1.2:7878 (on this computer) · connected
//!  Chats        │ [20:14] bob: pizza at 8?
//!  ▸ Home       │ [20:15] you: see you there
//!    bob        │
//!    carol    2 │
//!    #friends   │
//! ──────────────┴─────────────────────────────────────────────────────
//!  to bob> _
//!  Enter send · Enter on an empty line: menu · Ctrl-N/Ctrl-P next chat · Ctrl-Q quit
//! ```
//!
//! On the left, the chats: Home (your invite code, and every notice), each
//! contact and each group, with the number of messages you have not seen. On
//! the right, the chat you have open. Enter on an empty line opens the menu:
//! all Chatty does, picked with the arrow keys, so there are no commands to
//! remember (each choice runs a chat command, so it is checked exactly as typed
//! ones are). A yes-or-no question offers its two answers the same way, "No"
//! first. Each chat keeps its own lines, in memory only: like the rest of
//! Chatty, nothing you read or write is saved to disk.
//!
//! It is a `Screen`, so the chat itself (`cli::ChatShell`) is the same as on
//! the simple screens: what you type is handed to it line by line, and what it
//! and your friends have to say is shown with `show`. The app only adds where
//! each line goes, the list of chats, and the keys to move between them.
//!
//! Security is as on the other screens: what a friend writes is plain text
//! (control characters were refused already), and only Chatty's own
//! formatting has colours. Mouse support stays off, so your terminal's own
//! selection works for copying an invite code or a safety number.

use std::collections::HashMap;
use std::io::Stdout;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style as Look};
use ratatui::text::{Line as Row, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use tokio::sync::{mpsc, Notify};
use unicode_width::UnicodeWidthChar;

use crate::chats::Conversation;
use crate::screen::{chat_key, notice, BoxFuture, Line, Screen, Style, YES_OR_NO};

pub const HOME: &str = "Home";
/// Per chat: the oldest go first (memory only, never on disk).
pub const KEEP_LINES: usize = 2000;
/// How often the list of chats is read again (changes made in another terminal).
pub const REFRESH: Duration = Duration::from_secs(3);

const KEYS: &str = "Enter send · Enter on an empty line: menu · Ctrl-N/Ctrl-P next chat · PgUp/PgDn scroll · Ctrl-Q quit";
/// The longest line you can type or paste, in characters: well over what a
/// message or an invite code can be (longer ones are refused when sent).
pub const MAX_INPUT: usize = 64 * 1024;
const MENU_KEYS: &str = "↑/↓ choose · Enter pick · Esc close";

/// What the app needs from the chat (`cli::ChatShell`): the chats there are,
/// which one is open, and opening another.
pub trait ChatList: Send + Sync {
    /// Who what you type goes to, as the prompt says it.
    fn prompt(&self) -> String;
    fn current(&self) -> Option<Conversation>;
    fn conversations(&self) -> Vec<Conversation>;
    fn open(&self, conversation: Option<Conversation>);
    /// Commands, contacts and groups, for Tab.
    fn completions(&self) -> (Vec<String>, Vec<String>, Vec<String>);
    /// Who asks to join your relay (when it runs in this chat).
    fn requests(&self) -> Vec<String>;
    /// Whether a contact is online, where that is known (relay-free mode).
    fn online(&self, name: &str) -> Option<bool>;
}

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
    Quit,
}

/// A list to pick from: each choice is a label, and what picking it does.
#[derive(Clone, Debug)]
struct Menu {
    title: String,
    choices: Vec<(String, Action)>,
    chosen: usize,
}

impl Menu {
    fn new(title: &str, choices: Vec<(String, Action)>) -> Menu {
        Menu { title: title.to_owned(), choices, chosen: 0 }
    }
}

fn pick_contact(title: &str, contacts: &[Conversation], command: &str) -> Action {
    if contacts.is_empty() {
        return Action::Open(Menu::new(title, vec![("(nobody to choose: they are all in it already)".into(), Action::Run(String::new()))]));
    }
    Action::Open(Menu::new(title, contacts.iter().map(|c| (c.name().to_owned(), Action::Run(format!("{command} {}", c.name())))).collect()))
}

/// The line being typed.
#[derive(Default)]
struct Input {
    text: Vec<char>,
    cursor: usize,
    history: Vec<String>,
    /// Where the up arrow is in the history (len: the line being typed).
    browsing: Option<usize>,
}

impl Input {
    fn value(&self) -> String {
        self.text.iter().collect()
    }

    fn set(&mut self, text: &str) {
        self.text = text.chars().collect();
        self.cursor = self.text.len();
    }

    /// Insert at the cursor, up to [`MAX_INPUT`] characters in all (a huge
    /// paste is cut, rather than freezing the window).
    fn insert(&mut self, text: &str) {
        let room = MAX_INPUT.saturating_sub(self.text.len());
        let added: Vec<char> = text.chars().take(room).collect();
        let count = added.len();
        self.text.splice(self.cursor..self.cursor, added);
        self.cursor += count;
    }

    fn take(&mut self) -> String {
        let value = self.value();
        if !value.trim().is_empty() && self.history.last() != Some(&value) {
            self.history.push(value.clone()); // memory only
        }
        self.set("");
        self.browsing = None;
        value
    }

    fn back_in_history(&mut self, step: isize) {
        if self.history.is_empty() {
            return;
        }
        let at = self.browsing.unwrap_or(self.history.len()) as isize + step;
        let at = at.clamp(0, self.history.len() as isize) as usize;
        self.browsing = Some(at);
        let text = self.history.get(at).cloned().unwrap_or_default();
        self.set(&text);
    }
}

struct State {
    title: String,
    connection: String,
    chats: Option<Arc<dyn ChatList>>,
    list: Vec<Conversation>,
    /// None: Home.
    lines: HashMap<Option<String>, Vec<Line>>,
    /// Chat key -> lines not seen, in the order they came.
    unread: Vec<(String, usize)>,
    /// Lines above the newest, while you read back.
    scrolled: usize,
    /// The latest security warning, in the status bar until you open another chat.
    warning: String,
    prompt: String,
    /// The prompt asks a question (yes or no), rather than who you talk to.
    question: bool,
    menu: Option<Menu>,
    /// The question the next yes-or-no prompt asks (see `Screen::asking`).
    asking: Option<String>,
    input: Input,
    /// Tab's choices, while there is more than one.
    hint: String,
    page: usize,
}

impl State {
    fn open_key(&self) -> Option<String> {
        self.chats.as_ref().and_then(|chats| key_of(chats.current().as_ref()))
    }

    fn refresh(&mut self) {
        if let Some(chats) = &self.chats {
            self.list = chats.conversations();
        }
    }

    fn add(&mut self, chat: Option<String>, line: Line) {
        let open = self.open_key();
        let lines = self.lines.entry(chat.clone()).or_default();
        lines.push(line);
        if lines.len() > KEEP_LINES {
            let extra = lines.len() - KEEP_LINES;
            lines.drain(..extra);
        }
        if chat == open && self.scrolled > 0 {
            self.scrolled += 1; // stay where you were reading
        }
    }

    fn show(&mut self, line: Line) {
        let text = line.text();
        let here = self.open_key();
        match line.chat.clone() {
            // notices go where you are looking...
            None => {
                if here.is_some() {
                    self.add(None, line.clone()); // ...and to Home, which keeps them all
                }
                if line.is_warning() {
                    self.warning = text;
                }
                self.add(here, line);
            }
            Some(chat) if Some(&chat) == here.as_ref() => self.add(here, line),
            Some(chat) => {
                let incoming = line.incoming;
                self.add(Some(chat.clone()), line);
                if incoming {
                    match self.unread.iter_mut().find(|(key, _)| *key == chat) {
                        Some((_, count)) => *count += 1,
                        None => self.unread.push((chat, 1)),
                    }
                }
            }
        }
    }

    /// The answers to the question being asked, "No" first: Enter alone never agrees to anything.
    fn yes_or_no(&mut self) -> Menu {
        let title = self.asking.take().unwrap_or_else(|| "Your answer".to_owned());
        Menu::new(&title, vec![("No".into(), Action::Run("no".into())), ("Yes".into(), Action::Run("yes".into()))])
    }

    fn entries(&self) -> Vec<Option<Conversation>> {
        std::iter::once(None).chain(self.list.iter().cloned().map(Some)).collect()
    }

    fn select(&mut self, conversation: Option<Conversation>) {
        let Some(chats) = self.chats.clone() else { return };
        let key = key_of(conversation.as_ref());
        chats.open(conversation);
        if let Some(key) = key {
            self.unread.retain(|(chat, _)| *chat != key);
        }
        if self.connection == "connected" {
            self.warning.clear(); // seen: it stays in its chat, and in Home
        }
        self.scrolled = 0;
    }

    /// Open the next (1) or previous (-1) chat in the list.
    fn move_chat(&mut self, step: isize) {
        if self.chats.is_none() {
            return;
        }
        let entries = self.entries();
        let here = self.open_key();
        let index = entries.iter().position(|e| key_of(e.as_ref()) == here).unwrap_or(0) as isize;
        let next = (index + step).rem_euclid(entries.len() as isize) as usize;
        self.select(entries[next].clone());
    }

    fn scroll(&mut self, lines: isize) {
        let shown = self.lines.get(&self.open_key()).map_or(0, Vec::len);
        self.scrolled = (self.scrolled as isize + lines).clamp(0, shown.saturating_sub(1) as isize) as usize;
    }

    fn visible(&self) -> &[Line] {
        let lines = self.lines.get(&self.open_key()).map_or(&[][..], Vec::as_slice);
        &lines[..lines.len() - self.scrolled.min(lines.len())]
    }

    fn prompt_text(&self) -> String {
        match &self.chats {
            Some(chats) if !self.question => chats.prompt(),
            _ => self.prompt.clone(),
        }
    }

    /// Everything Chatty does, to pick from: no commands to remember.
    fn open_menu(&mut self) {
        let Some(chats) = self.chats.clone() else { return };
        self.refresh();
        let directs: Vec<Conversation> = self.list.iter().filter(|c| c.group().is_none()).cloned().collect();
        let groups: Vec<Conversation> = self.list.iter().filter(|c| c.group().is_some()).cloned().collect();
        let mut choices: Vec<(String, Action)> = chats
            .requests()
            .into_iter()
            .map(|name| (format!("Let {name} in (asks to join your relay)"), Action::Run(format!("/accept {name}"))))
            .collect();
        if !self.list.is_empty() {
            let talk = self.list.iter().map(|c| (label(Some(c)), Action::Select(Some(c.clone())))).collect();
            choices.push(("Talk to...".into(), Action::Open(Menu::new("Talk to", talk))));
        }
        if let Some(current) = chats.current() {
            choices.push((
                format!("Send a file to {}", label(Some(&current))),
                Action::Fill("/send ".into(), "type or drop the file here (Tab completes its name), then press Enter".into()),
            ));
        }
        choices.push((
            "Add a friend (paste their invite code)".into(),
            Action::Fill("/add ".into(), "paste your friend's invite code (chatty1.... or chatty2....) here, then press Enter".into()),
        ));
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
        choices.push(("All commands (help)".into(), Action::Run("/help".into())));
        choices.push(("Quit Chatty".into(), Action::Quit));
        self.menu = Some(Menu::new("Chatty", choices));
    }

    /// Complete the command or name before the cursor, as far as it is certain.
    fn complete(&mut self) {
        let Some(chats) = self.chats.clone() else { return };
        let text: String = self.input.text[..self.input.cursor].iter().collect();
        if !text.starts_with('/') {
            return;
        }
        let (commands, contacts, groups) = chats.completions();
        let words: Vec<&str> = text.split(' ').collect();
        let word = *words.last().unwrap_or(&"");
        let (command, position) = (words[0], words.len() - 1);
        let mut paths = false;
        let names: Vec<String> = if position == 0 {
            commands
        } else if command == "/send" && position >= 2 {
            paths = true;
            Vec::new()
        } else if ["/newgroup", "/groupadd"].contains(&command) && position >= 2 {
            contacts
        } else if command == "/groupadd" && position == 1 {
            groups
        } else if ["/verify", "/remove"].contains(&command) && position == 1 {
            contacts
        } else if ["/to", "/msg", "/send"].contains(&command) && position == 1 {
            paths = command == "/send" && !word.is_empty();
            [contacts, groups].concat()
        } else if command == "/accept" && position == 1 {
            chats.requests()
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
        let after: String = self.input.text[self.input.cursor..].iter().collect();
        let completed = format!("{before}{}", if common.len() > typed.len() { &common } else { &typed });
        self.input.set(&format!("{completed}{after}"));
        self.input.cursor = completed.chars().count();
    }
}

/// File names that start as `typed` does (a path, maybe with ~).
fn complete_path(typed: &str) -> Vec<String> {
    let expanded = if let Some(rest) = typed.strip_prefix('~') {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(|home| format!("{}{rest}", home.to_string_lossy()))
            .unwrap_or(typed.to_owned())
    } else {
        typed.to_owned()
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

/// Chats on the left, the open chat on the right, what you type at the bottom.
pub struct ChatApp {
    state: Arc<Mutex<State>>,
    typed: mpsc::UnboundedSender<Option<String>>,
    lines: tokio::sync::Mutex<mpsc::UnboundedReceiver<Option<String>>>,
    redraw: Arc<Notify>,
    leaving: Arc<AtomicBool>,
    running: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ChatApp {
    pub fn new(title: &str) -> ChatApp {
        let (typed, lines) = mpsc::unbounded_channel();
        let state = State {
            title: title.to_owned(),
            connection: "connecting".into(),
            chats: None,
            list: Vec::new(),
            lines: HashMap::from([(None, Vec::new())]),
            unread: Vec::new(),
            scrolled: 0,
            warning: String::new(),
            prompt: "> ".into(),
            question: false,
            menu: None,
            asking: None,
            input: Input::default(),
            hint: String::new(),
            page: 10,
        };
        ChatApp {
            state: Arc::new(Mutex::new(state)),
            typed,
            lines: tokio::sync::Mutex::new(lines),
            redraw: Arc::new(Notify::new()),
            leaving: Arc::new(AtomicBool::new(false)),
            running: Mutex::new(None),
        }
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

    /// Something the window shows has changed.
    pub fn redraw(&self) {
        self.redraw.notify_one();
    }

    fn start(&self) {
        let mut running = self.running.lock().unwrap();
        if running.is_some() {
            return;
        }
        let (state, typed, redraw, leaving) = (self.state.clone(), self.typed.clone(), self.redraw.clone(), self.leaving.clone());
        *running = Some(tokio::spawn(async move {
            if let Err(e) = run(state, typed.clone(), redraw, leaving).await {
                eprintln!("the chat window failed: {e}");
            }
            let _ = typed.send(None);
        }));
    }
}

impl Screen for ChatApp {
    fn show(&self, line: Line) {
        self.state.lock().unwrap().show(line);
        self.redraw.notify_one();
    }

    fn asking(&self, question: &str) {
        self.state.lock().unwrap().asking = Some(question.to_owned());
    }

    fn read_line(&self, prompt: String) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            if self.leaving.load(Ordering::SeqCst) {
                return None;
            }
            self.start();
            {
                let mut state = self.state.lock().unwrap();
                state.refresh();
                // The usual prompt follows the chat you open; a question stays as asked.
                state.question = state.chats.as_ref().is_none_or(|chats| prompt != chats.prompt());
                if prompt == YES_OR_NO {
                    state.menu = Some(state.yes_or_no());
                }
                state.prompt = prompt;
            }
            self.redraw.notify_one();
            let line = self.lines.lock().await.recv().await.flatten();
            if line.is_none() {
                self.leaving.store(true, Ordering::SeqCst);
            }
            line
        })
    }

    fn connection_lost(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if self.running.lock().unwrap().is_none() || self.leaving.load(Ordering::SeqCst) {
                return;
            }
            {
                let mut state = self.state.lock().unwrap();
                state.connection = "disconnected".into();
                state.menu = None;
                state.warning = "Disconnected: press Enter to leave".into();
                state.prompt = "press Enter to leave> ".into();
                state.question = true;
            }
            self.redraw.notify_one();
            let _ = self.lines.lock().await.recv().await;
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
        })
    }
}

/// The window: draws, and turns keys into what you type, until you leave.
async fn run(
    state: Arc<Mutex<State>>,
    typed: mpsc::UnboundedSender<Option<String>>,
    redraw: Arc<Notify>,
    leaving: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let mut terminal = ratatui::try_init()?; // restores the terminal on a panic too
    terminal.clear()?; // whatever was printed before must not show through
    let _ = crossterm::execute!(std::io::stdout(), crossterm::event::EnableBracketedPaste);
    let (events_tx, mut events) = mpsc::unbounded_channel();
    let stop = Arc::new(AtomicBool::new(false));
    let reading = stop.clone();
    let reader = std::thread::spawn(move || {
        while !reading.load(Ordering::SeqCst) {
            if event::poll(Duration::from_millis(100)).unwrap_or(false) {
                match event::read() {
                    Ok(event) => {
                        if events_tx.send(event).is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        }
    });
    let mut refresh = tokio::time::interval(REFRESH);
    let result = loop {
        if leaving.load(Ordering::SeqCst) {
            break Ok(());
        }
        if let Err(e) = draw(&mut terminal, &state) {
            break Err(e);
        }
        tokio::select! {
            event = events.recv() => match event {
                Some(event) => {
                    let mut state = state.lock().unwrap();
                    handle(&mut state, event, &typed);
                }
                None => break Ok(()),
            },
            _ = redraw.notified() => {}
            _ = refresh.tick() => state.lock().unwrap().refresh(),
        }
    };
    stop.store(true, Ordering::SeqCst);
    let _ = tokio::task::spawn_blocking(move || reader.join()).await;
    let _ = crossterm::execute!(std::io::stdout(), crossterm::event::DisableBracketedPaste);
    ratatui::restore();
    result
}

fn handle(state: &mut State, event: Event, typed: &mpsc::UnboundedSender<Option<String>>) {
    match event {
        Event::Key(key) if key.kind != KeyEventKind::Release => handle_key(state, key, typed),
        Event::Paste(text) => {
            state.menu = None; // typing instead of picking
            state.input.insert(&text.replace(['\r', '\n'], " "));
        }
        _ => {}
    }
}

fn act(state: &mut State, action: Action, typed: &mpsc::UnboundedSender<Option<String>>) {
    match action {
        Action::Run(command) if command.is_empty() => {}
        Action::Run(command) => {
            let _ = typed.send(Some(command));
        }
        Action::Fill(start, hint) => {
            state.input.set(&start);
            state.show(notice(&hint));
        }
        Action::Select(conversation) => state.select(conversation),
        Action::Open(menu) => state.menu = Some(menu),
        Action::Quit => {
            let _ = typed.send(None);
        }
    }
}

fn handle_key(state: &mut State, key: KeyEvent, typed: &mpsc::UnboundedSender<Option<String>>) {
    let control = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    let typed_nothing = state.input.text.is_empty();
    if key.code != KeyCode::Tab {
        state.hint.clear();
    }
    if let Some(menu) = state.menu.as_mut() {
        match key.code {
            KeyCode::Enter if typed_nothing => {
                let action = menu.choices[menu.chosen].1.clone();
                state.menu = None;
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
                state.menu = None;
                return;
            }
            _ => {}
        }
    }
    match key.code {
        KeyCode::Enter if typed_nothing && state.chats.is_some() && !state.question => state.open_menu(),
        KeyCode::Enter => {
            let line = state.input.take();
            state.scrolled = 0;
            let _ = typed.send(Some(line));
        }
        KeyCode::Char('n') if control => state.move_chat(1),
        KeyCode::Char('p') if control => state.move_chat(-1),
        KeyCode::Down if alt => state.move_chat(1),
        KeyCode::Up if alt => state.move_chat(-1),
        KeyCode::Char('q') if control => {
            let _ = typed.send(None);
        }
        KeyCode::Char('c') | KeyCode::Char('d') if control => {
            if typed_nothing {
                let _ = typed.send(None);
            } else {
                state.input.set(""); // first a half-typed line goes, then the chat
            }
        }
        KeyCode::Char('u') if control => {
            let after: String = state.input.text[state.input.cursor..].iter().collect();
            state.input.set(&after);
            state.input.cursor = 0;
        }
        KeyCode::Char('a') if control => state.input.cursor = 0,
        KeyCode::Char('e') if control => state.input.cursor = state.input.text.len(),
        KeyCode::PageUp => state.scroll(state.page as isize),
        KeyCode::PageDown => state.scroll(-(state.page as isize)),
        KeyCode::F(1) => {
            let _ = typed.send(Some("/help".into()));
        }
        KeyCode::Tab => state.complete(),
        KeyCode::Up => state.input.back_in_history(-1),
        KeyCode::Down => state.input.back_in_history(1),
        KeyCode::Left => state.input.cursor = state.input.cursor.saturating_sub(1),
        KeyCode::Right => state.input.cursor = (state.input.cursor + 1).min(state.input.text.len()),
        KeyCode::Home => state.input.cursor = 0,
        KeyCode::End => state.input.cursor = state.input.text.len(),
        KeyCode::Backspace if state.input.cursor > 0 => {
            state.input.cursor -= 1;
            let at = state.input.cursor;
            state.input.text.remove(at);
        }
        KeyCode::Delete if state.input.cursor < state.input.text.len() => {
            let at = state.input.cursor;
            state.input.text.remove(at);
        }
        KeyCode::Char(c) if !control && !alt => {
            state.menu = None; // typing instead of picking
            state.input.insert(&c.to_string());
        }
        _ => {}
    }
}

// --- drawing ---------------------------------------------------------------------------

fn look(style: Style) -> Look {
    match style {
        Style::Plain => Look::default(),
        Style::Time => Look::default().fg(Color::DarkGray),
        Style::Sender => Look::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        Style::Group => Look::default().fg(Color::Magenta),
        Style::Notice => Look::default().fg(Color::Yellow),
        Style::Warning => Look::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        Style::Prompt => Look::default().add_modifier(Modifier::BOLD),
        Style::Own => Look::default().fg(Color::Green),
    }
}

/// `line` broken into rows of at most `width` columns.
fn wrap(line: &Line, width: usize) -> Vec<Row<'static>> {
    let width = width.max(1);
    let mut rows = Vec::new();
    let mut row: Vec<Span<'static>> = Vec::new();
    let mut used = 0;
    for (style, text) in &line.parts {
        let mut piece = String::new();
        for c in crate::screen::displayable(text).chars() {
            let w = c.width().unwrap_or(0);
            if used + w > width && used > 0 {
                row.push(Span::styled(std::mem::take(&mut piece), look(*style)));
                rows.push(Row::from(std::mem::take(&mut row)));
                used = 0;
            }
            piece.push(c);
            used += w;
        }
        if !piece.is_empty() {
            row.push(Span::styled(piece, look(*style)));
        }
    }
    rows.push(Row::from(row));
    rows
}

fn draw(terminal: &mut Terminal<CrosstermBackend<Stdout>>, state: &Mutex<State>) -> std::io::Result<()> {
    terminal.draw(|frame| {
        let mut state = state.lock().unwrap();
        render(frame, &mut state);
    })?;
    Ok(())
}

fn render(frame: &mut Frame, state: &mut State) {
    let rule = Look::default().fg(Color::DarkGray);
    let reverse = Look::default().add_modifier(Modifier::REVERSED);
    let [header, body, line, typing, status] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(1), Constraint::Length(1), Constraint::Length(1), Constraint::Length(1)])
            .areas(frame.area());

    let state_look = if state.connection == "connected" {
        reverse.add_modifier(Modifier::BOLD)
    } else {
        reverse.add_modifier(Modifier::BOLD).fg(Color::Red)
    };
    frame.render_widget(
        Paragraph::new(Row::from(vec![
            Span::styled(format!(" {} · ", state.title), reverse),
            Span::styled(state.connection.clone(), state_look),
            Span::styled(" ".repeat(frame.area().width as usize), reverse),
        ])),
        header,
    );

    let widest = std::iter::once(HOME.len()).chain(state.list.iter().map(|c| label(Some(c)).chars().count())).max().unwrap_or(4);
    let list_width = (widest + 9).clamp(14, 30) as u16;
    let [chats, bar, messages] =
        Layout::horizontal([Constraint::Length(list_width), Constraint::Length(1), Constraint::Min(1)]).areas(body);
    let here = state.open_key();
    let mut rows = vec![Row::from(Span::styled(" Chats", Look::default().add_modifier(Modifier::BOLD)))];
    for entry in state.entries() {
        let key = key_of(entry.as_ref());
        let name = label(entry.as_ref());
        let mut spans = if key == here {
            vec![Span::styled(format!(" ▸ {name} "), reverse.add_modifier(Modifier::BOLD))]
        } else {
            vec![Span::raw(format!("   {name} "))]
        };
        let direct = entry.as_ref().filter(|c| c.group().is_none());
        match direct.and_then(|c| state.chats.as_ref()?.online(c.name())) {
            Some(true) => spans.push(Span::styled("●", Look::default().fg(Color::Green))),
            Some(false) => spans.push(Span::styled("○", rule)),
            None => {}
        }
        let unread = key.as_ref().and_then(|k| state.unread.iter().find(|(chat, _)| chat == k)).map_or(0, |(_, n)| *n);
        if unread > 0 {
            spans.push(Span::styled(format!(" {unread}"), Look::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)));
        }
        rows.push(Row::from(spans));
    }
    if state.list.is_empty() {
        rows.push(Row::from(Span::styled("   (none yet)", look(Style::Notice))));
    }
    frame.render_widget(Paragraph::new(rows), chats);
    frame.render_widget(Paragraph::new(vec![Row::from(Span::styled("│", rule)); bar.height as usize]), bar);

    // The newest lines at the bottom (or where you scrolled back to).
    let width = messages.width as usize;
    let height = messages.height as usize;
    state.page = height.saturating_sub(2).max(1);
    let mut shown: Vec<Row> = Vec::new();
    for line in state.visible().iter().rev() {
        let mut wrapped = wrap(line, width);
        wrapped.extend(shown);
        shown = wrapped;
        if shown.len() >= height {
            break;
        }
    }
    let skip = shown.len().saturating_sub(height);
    frame.render_widget(Paragraph::new(shown.split_off(skip)), messages);

    let mut ruled = "─".repeat(list_width as usize);
    ruled.push('┴');
    ruled.push_str(&"─".repeat(frame.area().width.saturating_sub(list_width + 1) as usize));
    frame.render_widget(Paragraph::new(Span::styled(ruled, rule)), line);

    let prompt = state.prompt_text();
    let prompt_width = prompt.chars().map(|c| c.width().unwrap_or(0)).sum::<usize>() as u16;
    let [prompt_area, input_area] = Layout::horizontal([Constraint::Length(prompt_width), Constraint::Min(1)]).areas(typing);
    frame.render_widget(Paragraph::new(Span::styled(prompt, look(Style::Prompt))), prompt_area);
    let before: usize = state.input.text[..state.input.cursor].iter().map(|c| c.width().unwrap_or(0)).sum();
    let room = input_area.width.max(1) as usize;
    let offset = before.saturating_sub(room - 1);
    let mut skipped = 0;
    let visible: String = state
        .input
        .text
        .iter()
        .skip_while(|c| {
            let skip = skipped < offset;
            skipped += c.width().unwrap_or(0);
            skip
        })
        .collect();
    frame.render_widget(Paragraph::new(Span::styled(visible, look(Style::Own))), input_area);
    if state.menu.is_none() {
        frame.set_cursor_position((input_area.x + (before - offset) as u16, input_area.y));
    }

    let alert = reverse.fg(Color::Yellow).add_modifier(Modifier::BOLD);
    let fill = |text: String, style: Look| Span::styled(format!("{text:<width$}", width = frame.area().width as usize), style);
    let status_row = if state.menu.is_some() {
        Row::from(fill(format!(" {MENU_KEYS} "), reverse))
    } else if !state.hint.is_empty() {
        Row::from(fill(format!(" {} ", state.hint), reverse))
    } else if state.scrolled > 0 {
        Row::from(fill(format!(" reading back ({} newer below): PgDn to return ", state.scrolled), alert))
    } else if !state.warning.is_empty() {
        Row::from(fill(format!(" {} ", state.warning.chars().take(200).collect::<String>()), alert))
    } else if !state.unread.is_empty() {
        let waiting = state.unread.iter().map(|(chat, n)| format!("{chat} ({n})")).collect::<Vec<_>>().join(", ");
        Row::from(vec![Span::styled(format!(" new: {waiting} "), alert), fill(" · Ctrl-N/Ctrl-P to open ".into(), reverse)])
    } else {
        Row::from(fill(format!(" {KEYS} "), reverse))
    };
    frame.render_widget(Paragraph::new(status_row), status);

    if let Some(menu) = &state.menu {
        let mut rows =
            vec![Row::from(Span::styled(format!(" {} ", menu.title), Look::default().add_modifier(Modifier::BOLD))), Row::default()];
        for (number, (text, _)) in menu.choices.iter().enumerate() {
            let chosen = number == menu.chosen;
            let style = if chosen { reverse.add_modifier(Modifier::BOLD) } else { Look::default() };
            rows.push(Row::from(Span::styled(format!(" {} {text} ", if chosen { '▸' } else { ' ' }), style)));
        }
        let width = (rows.iter().map(Row::width).max().unwrap_or(10) as u16 + 2).min(72).min(frame.area().width);
        let height = (rows.len() as u16 + 2).min(frame.area().height);
        let area =
            Rect { x: (frame.area().width.saturating_sub(width)) / 2, y: (frame.area().height.saturating_sub(height)) / 2, width, height };
        frame.render_widget(Clear, area);
        frame.render_widget(Paragraph::new(rows).wrap(Wrap { trim: false }).block(Block::default().borders(Borders::ALL)), area);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::Style;
    use ratatui::backend::TestBackend;

    struct Chats {
        current: Mutex<Option<Conversation>>,
        list: Vec<Conversation>,
        online: Option<Vec<String>>,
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
        fn requests(&self) -> Vec<String> {
            vec![]
        }
        fn online(&self, name: &str) -> Option<bool> {
            self.online.as_ref().map(|online| online.iter().any(|n| n == name))
        }
    }

    fn app() -> (ChatApp, Arc<Chats>) {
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
        });
        app.attach(chats.clone());
        (app, chats)
    }

    fn incoming(sender: &str, text: &str) -> Line {
        Line::new(vec![(Style::Sender, sender.into()), (Style::Plain, format!(": {text}"))]).in_chat(sender.into(), true)
    }

    fn key(code: KeyCode) -> Event {
        Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn ctrl(c: char) -> Event {
        Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL))
    }

    fn screen_text(state: &mut State) -> String {
        let mut terminal = Terminal::new(TestBackend::new(90, 16)).unwrap();
        terminal.draw(|frame| render(frame, state)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        (0..buffer.area.height)
            .map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol().to_string()).collect::<String>().trim_end().to_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn lines_go_to_their_chat_and_count_as_unread_until_opened() {
        let (app, chats) = app();
        app.show(incoming("bob", "pizza at 8?"));
        app.show(incoming("bob", "or 9?"));
        app.show(notice("connected"));
        let mut state = app.state.lock().unwrap();
        assert_eq!(state.unread, vec![("bob".to_string(), 2)]);
        assert_eq!(state.visible().len(), 1); // Home: the notice only
        let screen = screen_text(&mut state);
        assert!(screen.contains("Chatty · alice · connecting"), "{screen}");
        assert!(screen.contains("bob  2"), "{screen}");
        assert!(screen.contains("new: bob (2)"), "{screen}");
        state.move_chat(1);
        assert_eq!(chats.current(), Some(Conversation::Direct("bob".into())));
        assert!(state.unread.is_empty());
        let screen = screen_text(&mut state);
        assert!(screen.contains("bob: pizza at 8?") && screen.contains("to bob>"), "{screen}");
        state.move_chat(-1);
        state.move_chat(-1); // around to the last
        assert_eq!(chats.current().unwrap().name(), "friends");
    }

    #[test]
    fn who_is_online_is_marked_where_it_is_known() {
        let (app, _) = app_with(Some(vec!["bob".into()]));
        app.show(incoming("bob", "hi"));
        let screen = screen_text(&mut app.state.lock().unwrap());
        assert!(screen.contains("bob ● 1") && screen.contains("carol ○"), "{screen}");
        assert!(screen.lines().any(|l| l.contains("#friends") && !l.contains(['●', '○'])), "{screen}");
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
        assert!(state.warning.contains("invalid handshake"));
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
        assert!(screen_text(&mut state).contains("▸ Show my invite code"));
        handle(&mut state, key(KeyCode::Enter), &typed);
        assert_eq!(received.try_recv().unwrap(), Some("/invite".into()));
        assert!(state.menu.is_none());
        // Typing closes the menu: you type instead of picking.
        handle(&mut state, key(KeyCode::Enter), &typed);
        handle(&mut state, key(KeyCode::Char('h')), &typed);
        assert!(state.menu.is_none());
        handle(&mut state, key(KeyCode::Char('i')), &typed);
        handle(&mut state, key(KeyCode::Enter), &typed);
        assert_eq!(received.try_recv().unwrap(), Some("hi".into()));
    }

    #[test]
    fn a_yes_or_no_question_offers_no_first() {
        let (app, _) = app();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        app.asking("Remove bob?");
        app.show(notice("Remove bob?"));
        // A notice from the network arrives before the answer is asked for:
        // it must not become the question the answers seem to belong to.
        app.show(notice("ignored a connection attempt from unknown user 'yes_means_keep'"));
        // As read_line sets it up (without starting the window).
        let mut state = app.state.lock().unwrap();
        state.question = true;
        let menu = state.yes_or_no();
        assert_eq!(menu.title, "Remove bob?");
        state.menu = Some(menu);
        let (typed, mut received) = mpsc::unbounded_channel();
        handle(&mut state, key(KeyCode::Enter), &typed);
        assert_eq!(received.try_recv().unwrap(), Some("no".into()));
        drop(runtime);
    }

    #[test]
    fn a_huge_paste_is_cut_and_stays_quick() {
        let (app, _) = app();
        let (typed, _received) = mpsc::unbounded_channel();
        let mut state = app.state.lock().unwrap();
        let start = std::time::Instant::now();
        handle(&mut state, Event::Paste("x".repeat(10 * MAX_INPUT)), &typed);
        handle(&mut state, Event::Paste("more".into()), &typed);
        assert_eq!(state.input.text.len(), MAX_INPUT);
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
        assert_eq!(state.input.value(), "/verify ");
        handle(&mut state, key(KeyCode::Char('c')), &typed);
        handle(&mut state, key(KeyCode::Tab), &typed);
        assert_eq!(state.input.value(), "/verify carol ");
        state.input.set("/to b");
        handle(&mut state, key(KeyCode::Tab), &typed);
        assert_eq!(state.input.value(), "/to b"); // bob or bea: both are offered
        assert!(state.hint.contains("bob") && state.hint.contains("bea"));
        handle(&mut state, ctrl('c'), &typed);
        assert_eq!(state.input.value(), "");
        assert!(received.try_recv().is_err());
        handle(&mut state, ctrl('c'), &typed);
        assert_eq!(received.try_recv().unwrap(), None);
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
