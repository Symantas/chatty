// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The first run, and every start: full-screen pages from opening Chatty to chatting.
//!
//! ```text
//! What Chatty may do  ->  your name and passphrase  ->  swap codes with a
//! friend  ->  compare numbers on a call  ->  the chat
//! ```
//!
//! Each page asks one thing, and Enter is always the next step; where agreeing
//! matters (do the numbers match?), Enter alone never agrees. Chatty asks here,
//! once and in plain words, for what it does to this computer: installing
//! itself, connecting through Tor, and looking at other programs for spy tools.
//!
//! The pages only ask and show: what they lead to (making keys, installing,
//! adding a friend) is done by a [`Host`], in a thread of its own so the window
//! never freezes. A terminal too small for this, or a pipe, gets the questions
//! as plain text instead (`cli::cmd_setup`).

use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use zeroize::Zeroizing;

use crate::cli::{push_secret, MAX_SECRET_BYTES, MIN_PASSPHRASE};
use crate::crypto::PublicIdentity;
use crate::invite::Invite;
use crate::look::{bold, color, columns, finish, ink, tail, wrap_words, Ability, Canvas, Depth, ALARM, ASH, BONE, FIELD, INK, LIME};
use crate::protocol::MAX_USERNAME;
use crate::rings::{self, cast, Gallery, Scene, Seed};

/// The smallest window the pages fit in.
pub const SMALLEST: (u16, u16) = (64, 22);
/// From this width there is room for a ring next to the text.
const WITH_RING: u16 = 100;
const FRAME: Duration = Duration::from_millis(50);

/// What you let Chatty do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allowed {
    /// Install itself (None: it is installed already, so this is not asked).
    pub install: Option<bool>,
    /// Reach friends directly through Tor, without a relay.
    pub private: bool,
    /// Look at the other programs on this computer for spy tools.
    pub watch: bool,
}

/// Your identity, as the pages show it.
#[derive(Clone, Debug)]
pub struct Me {
    pub name: String,
    pub key: PublicIdentity,
    /// Your invite code (not secret).
    pub code: String,
}

/// Something that did not work, in words, and whether trying again may help.
pub type Trouble = String;

/// Does what the pages lead to. Each may take a while, and is called from a thread of its own.
pub trait Host: Send + Sync + 'static {
    /// Check a name as you typed it: the name as it will be, or what is wrong with it.
    fn name(&self, typed: &str) -> Result<String, String>;
    /// Make your keys (unless there are some), then do what is allowed.
    /// Called again to try again: what was done already is not done twice.
    /// `doing` hears what it is busy with.
    fn make(&self, you: Option<(String, Zeroizing<String>)>, allowed: Allowed, doing: &dyn Fn(&str))
        -> Result<(Me, Vec<Trouble>), Trouble>;
    /// Whether this friend can be added; if not, why.
    fn check(&self, invite: &Invite) -> Result<(), Trouble>;
    /// Add a friend whose number you compared.
    fn add(&self, invite: &Invite) -> Result<(), Trouble>;
    /// Put your code on the clipboard; false if that is not possible here.
    fn copy(&self, code: &str) -> bool;
    /// Open your keys.
    fn unlock(&self, passphrase: Zeroizing<String>) -> Result<(), Trouble>;
}

/// How it ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Go on to the chat.
    Done,
    /// You closed it.
    Left,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Allow,
    You,
    Making,
    Friend,
    Compare,
    Joined,
    Unlock,
}

/// What was asked of the host, and has come back.
enum Told {
    Doing(String),
    Made(Box<Result<(Me, Vec<Trouble>), Trouble>>),
    Copied(bool),
    Added(Result<(), Trouble>),
    Unlocked(Result<(), Trouble>),
}

fn empty_secret() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(MAX_SECRET_BYTES))
}

struct Pages {
    host: Arc<dyn Host>,
    page: Page,
    allowed: Allowed,
    /// The row or button chosen.
    chosen: usize,
    /// The keys exist already: do not ask for a name.
    known: bool,
    name: Vec<char>,
    cursor: usize,
    /// On the name's page: 0 the name, 1 the passphrase, 2 the passphrase again.
    field: usize,
    secret: Zeroizing<String>,
    again: Zeroizing<String>,
    /// What is wrong, or happened, in one sentence.
    said: String,
    me: Option<Me>,
    troubles: Vec<Trouble>,
    copied: Option<bool>,
    code: Vec<char>,
    friend: Option<Invite>,
    busy: Option<String>,
    told: Option<Receiver<Told>>,
    /// How much of the ring there is (see `rings::cast`); it follows where you are.
    solid: f32,
    end: Option<End>,
}

impl Pages {
    fn new(host: Arc<dyn Host>, page: Page, known: bool, allowed: Allowed) -> Pages {
        Pages {
            host,
            page,
            allowed,
            chosen: 0,
            known,
            name: Vec::new(),
            cursor: 0,
            field: 0,
            secret: empty_secret(),
            again: empty_secret(),
            said: String::new(),
            me: None,
            troubles: Vec::new(),
            copied: None,
            code: Vec::new(),
            friend: None,
            busy: None,
            told: None,
            solid: 0.0,
            end: None,
        }
    }

    fn go(&mut self, page: Page) {
        (self.page, self.chosen, self.said) = (page, 0, String::new());
    }

    /// Have the host do something; what it says is heard in `hear`.
    fn ask(&mut self, doing: &str, work: impl FnOnce(&dyn Host, &dyn Fn(&str)) -> Told + Send + 'static) {
        let (tell, told) = channel();
        let host = self.host.clone();
        let busy = tell.clone();
        self.busy = Some(doing.to_owned());
        self.told = Some(told);
        std::thread::spawn(move || {
            let result = work(host.as_ref(), &|text| {
                let _ = busy.send(Told::Doing(text.to_owned()));
            });
            let _ = tell.send(result);
        });
    }

    /// Take in what the host has done; whether anything changed.
    fn hear(&mut self) -> bool {
        let Some(told) = &self.told else { return false };
        let news = match told.try_recv() {
            Ok(news) => news,
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => {
                // The thread ended without an answer: say so rather than wait for ever.
                (self.told, self.busy) = (None, None);
                self.said = "Something went wrong. Close Chatty and open it again.".into();
                return true;
            }
        };
        if let Told::Doing(text) = news {
            self.busy = Some(text);
            return true;
        }
        (self.told, self.busy) = (None, None);
        match news {
            Told::Doing(_) => {}
            Told::Made(made) => match *made {
                Ok((me, troubles)) => {
                    self.me = Some(me);
                    self.known = true;
                    self.troubles = troubles;
                    if self.troubles.is_empty() {
                        self.after_making();
                    }
                }
                Err(trouble) if self.known => self.troubles = vec![trouble],
                Err(trouble) => {
                    self.go(Page::You);
                    self.field = 0;
                    self.said = trouble;
                }
            },
            Told::Copied(copied) => self.copied = Some(copied),
            Told::Added(Ok(())) => self.go(Page::Joined),
            Told::Added(Err(trouble)) => {
                self.go(Page::Friend);
                self.said = trouble;
            }
            Told::Unlocked(Ok(())) => self.end = Some(End::Done),
            Told::Unlocked(Err(trouble)) => self.said = trouble,
        }
        true
    }

    fn make(&mut self) {
        self.go(Page::Making);
        self.troubles.clear();
        let you = (!self.known).then(|| (self.name.iter().collect(), std::mem::replace(&mut self.secret, empty_secret())));
        self.again = empty_secret();
        let allowed = self.allowed;
        self.ask("Making your key", move |host, doing| Told::Made(Box::new(host.make(you, allowed, doing))));
    }

    fn after_making(&mut self) {
        if !self.allowed.private || self.me.is_none() {
            // Which relay to use is asked in words, by the chat command.
            self.end = Some(End::Done);
            return;
        }
        self.go(Page::Friend);
        self.copy();
    }

    fn copy(&mut self) {
        let Some(code) = self.me.as_ref().map(|me| me.code.clone()) else { return };
        self.ask("", move |host, _| Told::Copied(host.copy(&code)));
    }

    // --- keys --------------------------------------------------------------------

    fn paste(&mut self, text: Zeroizing<String>) {
        match self.page {
            Page::Unlock | Page::You if self.busy.is_none() => {
                if self.page == Page::You && self.field == 0 {
                    text.chars().for_each(|c| self.type_name(c));
                } else if !push_secret(self.typed_secret(), text.trim_end_matches(['\r', '\n'])) {
                    self.said = format!("That is too long: at most {MAX_SECRET_BYTES} bytes.");
                }
            }
            Page::Friend => {
                self.code.extend(text.chars().filter(|c| !c.is_whitespace()).take(4096));
                self.code.truncate(4096);
                self.try_code();
            }
            _ => {}
        }
    }

    fn typed_secret(&mut self) -> &mut String {
        if self.page == Page::You && self.field == 2 {
            &mut self.again
        } else {
            &mut self.secret
        }
    }

    fn type_name(&mut self, c: char) {
        if self.name.len() < MAX_USERNAME && !c.is_whitespace() {
            self.name.insert(self.cursor, c);
            self.cursor += 1;
            self.said.clear();
        }
    }

    fn key(&mut self, key: KeyEvent) {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && matches!(key.code, KeyCode::Char('c' | 'q')) {
            self.end = Some(End::Left);
            return;
        }
        match self.page {
            Page::Allow => self.allow_key(key.code),
            Page::You => self.you_key(key.code, control),
            Page::Making => self.making_key(key.code),
            Page::Friend => self.friend_key(key.code, control),
            Page::Compare => self.compare_key(key.code),
            Page::Joined if key.code == KeyCode::Enter => self.end = Some(End::Done),
            Page::Joined => {}
            Page::Unlock => self.unlock_key(key.code, control),
        }
    }

    /// The switches shown: those there is something to ask about.
    fn switches(&self) -> Vec<(&'static str, &'static str, bool)> {
        let mut shown = Vec::new();
        if let Some(install) = self.allowed.install {
            let whereto = if cfg!(windows) {
                "Puts Chatty in your Start menu. No administrator needed."
            } else {
                "Puts Chatty with your other programs. No administrator needed."
            };
            shown.push(("Install for me", whereto, install));
        }
        shown.push((
            "Connect privately",
            "Reaches your friends directly through Tor, which Chatty gets for you. No server sees who you talk to.",
            self.allowed.private,
        ));
        shown.push((
            "Watch for spy tools",
            "Looks at the programs running here for ones that try to read Chatty. If it finds one, Chatty locks and closes. Nothing leaves this computer.",
            self.allowed.watch,
        ));
        shown
    }

    fn flip(&mut self) {
        let first = usize::from(self.allowed.install.is_none());
        match self.chosen + first {
            0 => self.allowed.install = self.allowed.install.map(|on| !on),
            1 => self.allowed.private = !self.allowed.private,
            _ => self.allowed.watch = !self.allowed.watch,
        }
    }

    fn allow_key(&mut self, key: KeyCode) {
        let count = self.switches().len();
        match key {
            KeyCode::Up => self.chosen = (self.chosen + count - 1) % count,
            KeyCode::Down | KeyCode::Tab => self.chosen = (self.chosen + 1) % count,
            KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right => self.flip(),
            KeyCode::Enter if self.known => self.make(),
            KeyCode::Enter => self.go(Page::You),
            KeyCode::Esc => self.end = Some(End::Left),
            _ => {}
        }
    }

    fn you_key(&mut self, key: KeyCode, control: bool) {
        match key {
            KeyCode::Enter | KeyCode::Tab | KeyCode::Down => self.next_field(key == KeyCode::Enter),
            KeyCode::Up | KeyCode::BackTab | KeyCode::Esc if self.field > 0 => {
                if self.field == 2 {
                    self.secret.clear(); // it is typed twice, or not at all
                }
                self.again.clear();
                self.field -= 1;
                self.said.clear();
            }
            KeyCode::Esc => self.go(Page::Allow),
            KeyCode::Left if self.field == 0 => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right if self.field == 0 => self.cursor = (self.cursor + 1).min(self.name.len()),
            KeyCode::Char('u') if control && self.field == 0 => (self.name, self.cursor) = (Vec::new(), 0),
            KeyCode::Backspace if self.field == 0 => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.name.remove(self.cursor);
                }
            }
            KeyCode::Char(c) if self.field == 0 && !control => self.type_name(c),
            _ => self.secret_key(key, control),
        }
    }

    fn secret_key(&mut self, key: KeyCode, control: bool) {
        let fits = match key {
            KeyCode::Char('u') if control => {
                self.typed_secret().clear();
                true
            }
            KeyCode::Char(c) if !control => push_secret(self.typed_secret(), c.encode_utf8(&mut [0; 4])),
            KeyCode::Backspace => {
                self.typed_secret().pop();
                true
            }
            _ => return,
        };
        self.said = if fits { String::new() } else { format!("That is too long: at most {MAX_SECRET_BYTES} bytes.") };
    }

    fn next_field(&mut self, enter: bool) {
        match self.field {
            0 => {
                let typed: String = self.name.iter().collect();
                match self.host.name(&typed) {
                    Ok(name) => {
                        self.name = name.chars().collect();
                        self.cursor = self.name.len();
                        self.field = 1;
                        self.said.clear();
                    }
                    Err(why) => self.said = why,
                }
            }
            1 if self.secret.chars().count() < MIN_PASSPHRASE => {
                self.said = format!("Use at least {MIN_PASSPHRASE} characters. A few words are easy to remember.");
            }
            1 => {
                self.field = 2;
                self.said.clear();
            }
            _ if !enter => {}
            _ if *self.again != *self.secret => {
                self.secret.clear();
                self.again.clear();
                self.field = 1;
                self.said = "Those two were not the same. Choose it again.".into();
            }
            _ => self.make(),
        }
    }

    fn making_key(&mut self, key: KeyCode) {
        if self.busy.is_some() || self.troubles.is_empty() {
            return;
        }
        match key {
            KeyCode::Left | KeyCode::Right | KeyCode::Tab => self.chosen = 1 - self.chosen,
            KeyCode::Enter if self.chosen == 0 => self.make(),
            KeyCode::Enter => self.after_making(),
            _ => {}
        }
    }

    fn friend_key(&mut self, key: KeyCode, control: bool) {
        match key {
            KeyCode::Enter if self.code.is_empty() => self.end = Some(End::Done),
            KeyCode::Enter => self.try_code(),
            KeyCode::Char('u') if control => self.code.clear(),
            KeyCode::Backspace => {
                self.code.pop();
            }
            KeyCode::F(2) if self.busy.is_none() => {
                self.copied = None;
                self.copy();
            }
            KeyCode::Esc => {
                self.code.clear();
                self.said.clear();
            }
            KeyCode::Char(c) if !control && !c.is_whitespace() && self.code.len() < 4096 => {
                self.code.push(c);
                self.said.clear();
            }
            _ => {}
        }
    }

    /// Read the friend's code; if it is one, on to comparing numbers.
    fn try_code(&mut self) {
        let typed: String = self.code.iter().collect();
        let read = Invite::decode(&typed).map_err(|_| "That is not a whole code. Copy all of it: it starts with \"chatty\".".to_owned());
        match read.and_then(|invite| self.host.check(&invite).map(|()| invite)) {
            Ok(invite) => {
                self.friend = Some(invite);
                self.code.clear();
                self.go(Page::Compare);
            }
            Err(why) => self.said = why,
        }
    }

    fn compare_key(&mut self, key: KeyCode) {
        if self.busy.as_ref().is_some_and(|b| !b.is_empty()) {
            return;
        }
        let Some(friend) = self.friend.clone() else { return };
        match key {
            KeyCode::Left | KeyCode::Right | KeyCode::Tab => self.chosen = 1 - self.chosen,
            KeyCode::Enter if self.chosen == 1 => {
                self.ask("Adding your friend", move |host, _| Told::Added(host.add(&friend)));
            }
            KeyCode::Enter => {
                self.go(Page::Friend);
                self.said =
                    format!("{} was not added: the number did not match. Ask them to send their code again, another way.", friend.username);
                self.friend = None;
            }
            KeyCode::Esc => {
                self.friend = None;
                self.go(Page::Friend);
            }
            _ => {}
        }
    }

    fn unlock_key(&mut self, key: KeyCode, control: bool) {
        if self.busy.is_some() {
            return;
        }
        match key {
            KeyCode::Esc => self.end = Some(End::Left),
            KeyCode::Enter if self.secret.is_empty() => {}
            KeyCode::Enter => {
                self.said.clear();
                let passphrase = std::mem::replace(&mut self.secret, empty_secret());
                self.ask("Unlocking", move |host, _| Told::Unlocked(host.unlock(passphrase)));
            }
            _ => self.secret_key(key, control),
        }
    }

    // --- drawing -------------------------------------------------------------------

    /// How solid the ring should be by now, from what you have done so far.
    fn wanted(&self) -> f32 {
        match self.page {
            Page::Allow => 0.24,
            Page::You if self.field == 0 => 0.30,
            Page::You => 0.34 + 0.02 * self.secret.chars().count().min(12) as f32,
            Page::Making if self.me.is_none() => 0.60,
            Page::Unlock if self.busy.is_some() => 1.1,
            Page::Unlock => 0.24 + 0.02 * self.secret.chars().count().min(12) as f32,
            _ => 1.1,
        }
    }

    /// A step towards it; whether the ring is still moving.
    fn settle(&mut self) -> bool {
        let gap = self.wanted() - self.solid;
        if gap.abs() < 0.01 {
            return false;
        }
        self.solid += gap * 0.22;
        true
    }

    fn scene(&self) -> Scene {
        // Before there is a key there is only dust, of no one's shape.
        const NOBODY: Seed = [0x5e, 0x21, 0xa7, 0xc3, 0x48, 0xd9, 0x0b, 0x64];
        let mine = self.me.as_ref().map_or(NOBODY, |me| rings::seed(&me.key));
        match (self.page, &self.friend) {
            (Page::Joined, Some(friend)) => Scene::Linked(mine, rings::seed(&friend.key)),
            (Page::Compare, Some(friend)) => Scene::Apart(mine, rings::seed(&friend.key)),
            // Someone still to come.
            (Page::Friend, _) => Scene::Apart(mine, NOBODY.map(|b| b.rotate_left(3) ^ 0x35)),
            _ => Scene::One(mine),
        }
    }

    fn render(&self, buf: &mut Buffer, gallery: &Gallery, ability: Ability) {
        let area = buf.area;
        let mut canvas = Canvas { buf };
        canvas.clear();
        let mut width = area.width;
        if area.width >= WITH_RING && ability.depth == Depth::Full {
            let left = area.width * 9 / 20 + 6;
            let space = Rect { x: left, width: area.width - left - 1, ..area };
            if let Some(sculpture) = gallery.get(self.scene(), space.width, space.height) {
                let waiting = self.page == Page::Friend;
                let solid = self.solid;
                cast(&mut canvas, space, &sculpture, ability.braille, &|_, _, friend| if friend && waiting { 0.24 } else { solid });
            }
            width = left;
        }
        let roomy = area.height >= 30;
        let mut sheet = Sheet {
            x: if area.width >= WITH_RING { 8 } else { 4 },
            y: if roomy { 3 } else { 1 },
            width: 0,
            // On a tall window the page is not stretched: what belongs together stays together.
            bottom: i32::from(area.height.min(36)),
            roomy,
            canvas,
        };
        sheet.width = i32::from(width) - sheet.x - 3;
        match self.page {
            Page::Allow => self.draw_allow(&mut sheet),
            Page::You => self.draw_you(&mut sheet),
            Page::Making => self.draw_making(&mut sheet),
            Page::Friend => self.draw_friend(&mut sheet),
            Page::Compare => self.draw_compare(&mut sheet),
            Page::Joined => self.draw_joined(&mut sheet),
            Page::Unlock => self.draw_unlock(&mut sheet),
        }
        finish(buf, ability.depth);
    }

    fn draw_allow(&self, s: &mut Sheet) {
        s.title("Chatty", "Private chat for you and a few friends.");
        for (i, (name, what, on)) in self.switches().into_iter().enumerate() {
            let rows = wrap_words(what, (s.width - 12).clamp(20, 44) as usize);
            if i == self.chosen {
                s.canvas.marker(s.x - 3, s.y, 1 + rows.len() as i32);
            }
            s.canvas.switch(s.x, s.y, on);
            s.canvas.text(s.x + 12, s.y, name, bold(BONE));
            for (j, row) in rows.iter().enumerate() {
                s.canvas.text(s.x + 12, s.y + 1 + j as i32, row, ink(ASH));
            }
            s.y += 1 + rows.len() as i32 + if s.roomy { 2 } else { 1 };
        }
        let after = s.buttons(&["Continue"], 0, "Enter");
        s.canvas.text(after, s.button_row(), "Space  on or off    ↑ ↓  move", ink(ASH));
    }

    fn draw_you(&self, s: &mut Sheet) {
        s.title("What should friends call you?", "This is the name they will see.");
        s.y += 1;
        let name = if self.field == 0 { Some(self.cursor) } else { None };
        s.typing(&self.name, name);
        s.y += if s.roomy { 5 } else { 3 };
        if self.field > 0 {
            s.canvas.text(s.x, s.y, if self.field == 1 { "Choose a passphrase" } else { "Type it once more" }, bold(BONE));
            let gap = if s.roomy { 2 } else { 1 };
            s.canvas.text(s.x, s.y + gap, "You type it each time you open Chatty. It can't be reset.", ink(ASH));
            s.y += if s.roomy { 5 } else { 3 };
            s.secret(if self.field == 1 { &self.secret } else { &self.again });
            s.y += 2;
        }
        s.say(&self.said);
        s.buttons(&["Continue"], 0, "Enter");
    }

    fn draw_making(&self, s: &mut Sheet) {
        if self.troubles.is_empty() {
            s.title("Getting ready", "This takes a moment the first time.");
            s.y += 1;
            if let Some(busy) = &self.busy {
                s.canvas.text(s.x, s.y, busy, ink(LIME));
            }
            return;
        }
        s.title("Almost ready", "Your key is made, but not everything worked.");
        for trouble in &self.troubles {
            s.y = s.canvas.paragraph(s.x, s.y, s.width.min(60) as usize, trouble, ink(BONE)) + 1;
        }
        s.buttons(&["Try again", "Go on without it"], self.chosen, "← →  then Enter");
    }

    fn draw_friend(&self, s: &mut Sheet) {
        let Some(me) = &self.me else { return };
        s.title("Add your first friend", "Swap codes once. Then you can chat.");
        s.canvas.text(s.x, s.y, "Send this to a friend", bold(BONE));
        s.y += if s.roomy { 2 } else { 1 };
        if self.copied == Some(true) {
            let after = s.canvas.text(s.x, s.y, &shorten(&me.code), ink(LIME));
            s.canvas.text(after + 3, s.y, "copied", ink(ASH));
            s.y += 1;
        } else {
            // All of it, to select with the mouse.
            s.y = s.canvas.paragraph(s.x, s.y, s.width.min(60) as usize, &me.code, ink(LIME));
        }
        s.y += if s.roomy { 3 } else { 1 };
        s.canvas.text(s.x, s.y, "Paste theirs here", bold(BONE));
        s.y += if s.roomy { 3 } else { 2 };
        s.typing(&self.code, Some(self.code.len()));
        s.y += 2;
        s.say(&self.said);
        let after = s.buttons(&[if self.code.is_empty() { "Not now" } else { "Continue" }], 0, "Enter");
        s.canvas.text(after, s.button_row(), "F2  copy my code again", ink(ASH));
    }

    fn draw_compare(&self, s: &mut Sheet) {
        let (Some(me), Some(friend)) = (&self.me, &self.friend) else { return };
        let name = &friend.username;
        if s.bottom < 34 {
            s.y = 1; // the large digits need the room
        }
        s.title(&format!("Call {name}. Is this their number?"), &format!("{name} reads it to you from their screen."));
        let theirs = friend.key.fingerprint();
        let groups: Vec<&str> = theirs.split(' ').collect();
        if s.roomy {
            s.y -= 2;
            for (i, group) in groups.iter().enumerate() {
                s.canvas.digits(s.x + (i as i32 % 2) * 26, s.y * 2 + (i as i32 / 2) * 9, group, BONE);
            }
            s.y += 18;
        } else {
            for row in groups.chunks(4) {
                s.canvas.text(s.x, s.y, &row.join("  "), bold(BONE));
                s.y += 2;
            }
        }
        s.canvas.text(s.x, s.y, &format!("Then read yours to {name}:"), ink(ASH));
        s.canvas.text(s.x, s.y + 1, &me.key.fingerprint(), ink(LIME));
        s.y += 3;
        if !s.roomy {
            s.canvas.text(s.x, s.y, "If someone is in the middle, the numbers won't match.", ink(ASH));
        }
        s.buttons(&["No", "Yes, it matches"], self.chosen, "← →  then Enter");
    }

    fn draw_joined(&self, s: &mut Sheet) {
        let name = self.friend.as_ref().map_or("", |f| &f.username);
        s.title(&format!("You and {name} are connected"), "Only the two of you can read what you write.");
        s.y += 1;
        let text =
            format!("Has {name} added your code too? Once they have, you can write to each other whenever you both have Chatty open.");
        s.y = s.canvas.paragraph(s.x, s.y, s.width.min(48) as usize, &text, ink(ASH));
        s.buttons(&["Start chatting"], 0, "Enter");
    }

    fn draw_unlock(&self, s: &mut Sheet) {
        s.title("Welcome back", "Your passphrase opens your chats.");
        s.y += 1;
        s.secret(&self.secret);
        s.y += 3;
        match &self.busy {
            Some(busy) => {
                s.canvas.text(s.x, s.y, busy, ink(LIME));
            }
            None => s.say(&self.said),
        }
        s.buttons(&["Open"], 0, "Enter");
    }
}

/// The start and the end of a code: enough to see which one it is.
fn shorten(code: &str) -> String {
    let all: Vec<char> = code.chars().collect();
    if all.len() < 24 {
        return code.to_owned();
    }
    all[..14].iter().chain(&['…']).chain(&all[all.len() - 4..]).collect()
}

/// The column of text on a page, drawn from the top down.
struct Sheet<'a> {
    canvas: Canvas<'a>,
    x: i32,
    y: i32,
    width: i32,
    bottom: i32,
    roomy: bool,
}

impl Sheet<'_> {
    fn title(&mut self, title: &str, line: &str) {
        self.canvas.text(self.x, self.y, title, bold(BONE));
        let gap = if self.roomy { 2 } else { 1 };
        self.canvas.text(self.x, self.y + gap, line, ink(ASH));
        self.y += gap + if self.roomy { 4 } else { 2 };
    }

    fn field(&mut self) -> i32 {
        let width = self.width.min(46);
        self.canvas.field(self.x, self.y, width);
        width - 4
    }

    /// A box with text in it, and the cursor if you are typing there.
    fn typing(&mut self, text: &[char], cursor: Option<usize>) {
        let room = self.field();
        let (shown, at) = tail(text, cursor.unwrap_or(0), room as usize);
        let on_field = |c| ink(c).bg(color(FIELD));
        self.canvas.text(self.x + 2, self.y, &" ".repeat(room as usize), on_field(BONE));
        self.canvas.text(self.x + 2, self.y, &shown, on_field(BONE));
        if cursor.is_some() {
            let under = shown.chars().scan(0, |x, c| {
                let start = *x;
                *x += columns(c.encode_utf8(&mut [0; 4]));
                Some((start, c))
            });
            let under = under.into_iter().find(|(start, _)| *start == at).map_or(' ', |(_, c)| c);
            self.canvas.text(self.x + 2 + at as i32, self.y, under.encode_utf8(&mut [0; 4]), ink(INK).bg(color(LIME)));
        }
    }

    /// A box with a dot for each character of a secret.
    fn secret(&mut self, secret: &str) {
        let dots = vec!['●'; secret.chars().count()];
        self.typing(&dots, Some(dots.len()));
    }

    /// What is wrong, if anything.
    fn say(&mut self, text: &str) {
        if !text.is_empty() {
            self.y = self.canvas.paragraph(self.x, self.y, self.width.min(60) as usize, text, ink(ALARM));
        }
    }

    fn button_row(&self) -> i32 {
        match self.bottom {
            34.. => self.bottom - 4,
            30.. => self.bottom - 3,
            _ => self.bottom - 2,
        }
    }

    /// The buttons at the bottom, and the key that presses the chosen one; returns the column after them.
    fn buttons(&mut self, buttons: &[&str], chosen: usize, keys: &str) -> i32 {
        let (mut x, y) = (self.x, self.button_row());
        for (i, text) in buttons.iter().enumerate() {
            x = self.canvas.button(x, y, text, i == chosen) + 2;
        }
        self.canvas.text(x + 1, y, keys, ink(if buttons.len() > 1 { ASH } else { BONE })) + 4
    }
}

/// Whether the pages can be shown in this terminal, as it is now.
pub fn fits() -> bool {
    crossterm::terminal::size().is_ok_and(|(width, height)| width >= SMALLEST.0 && height >= SMALLEST.1)
}

/// The first run. `known`: the keys exist, so only what is missing is asked.
/// `suggested` is a name to start from.
pub fn first_run(host: Arc<dyn Host>, allowed: Allowed, suggested: Option<String>, known: bool) -> std::io::Result<End> {
    let mut pages = Pages::new(host, Page::Allow, known, allowed);
    pages.name = suggested.unwrap_or_default().chars().collect();
    pages.cursor = pages.name.len();
    show(pages)
}

/// Ask for the passphrase until it opens your keys, or you leave.
pub fn unlock(host: Arc<dyn Host>) -> std::io::Result<End> {
    show(Pages::new(host, Page::Unlock, true, Allowed { install: None, private: false, watch: false }))
}

fn show(mut pages: Pages) -> std::io::Result<End> {
    let ability = Ability::here();
    let gallery = Gallery::new(|| {}); // looked at again every frame
    let mut terminal = ratatui::try_init()?; // restores the terminal on a panic too
    let _ = crossterm::execute!(std::io::stdout(), event::EnableBracketedPaste);
    let mut result = Ok(());
    let mut changed = true;
    let mut missing = true;
    while pages.end.is_none() && result.is_ok() {
        if changed || missing {
            missing = false;
            let drawn = terminal.draw(|frame| {
                pages.render(frame.buffer_mut(), &gallery, ability);
                missing = gallery.busy();
            });
            result = drawn.map(|_| ());
        }
        changed = pages.settle() | pages.hear();
        match event::poll(FRAME).and_then(|ready| ready.then(event::read).transpose()) {
            Ok(None) => {}
            Ok(Some(event)) => {
                changed = true;
                match event {
                    Event::Key(key) if key.kind != KeyEventKind::Release => pages.key(key),
                    Event::Paste(text) => pages.paste(Zeroizing::new(text)),
                    _ => {}
                }
            }
            Err(e) => result = Err(e),
        }
    }
    let _ = crossterm::execute!(std::io::stdout(), event::DisableBracketedPaste);
    ratatui::restore();
    result.map(|()| pages.end.unwrap_or(End::Left))
}

#[cfg(test)]
mod tests;
