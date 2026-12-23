// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The first run, and every start: full-screen pages from opening Chatty to chatting.
//!
//! ```text
//! What Chatty may do  ->  your name and passphrase  ->  your recovery code  ->
//! swap codes with a friend  ->  compare numbers and addresses on a call  ->  the chat
//! ```
//!
//! Each page asks one thing. One thing on it is lit, and Enter does what it
//! says; the arrows and Tab move the light, and the mouse does the same as
//! both. It starts on the next step; where agreeing matters (do the numbers
//! match?), it starts on "No", so Enter alone never agrees. Chatty asks here,
//! once and in plain words, for what it does to this computer: installing
//! itself, and looking at other programs and devices for spy tools.
//!
//! The pages only ask and show: what they lead to (making keys, installing,
//! adding a friend) is done by a [`Host`], in a thread of its own so the window
//! never freezes. A terminal too small for this, or a pipe, gets the questions
//! as plain text instead (`cli::cmd_setup`).

use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use zeroize::Zeroizing;

use crate::cli::{address_ends, empty_secret, push_secret, Typed, MAX_SECRET_BYTES};
use crate::crypto::PublicIdentity;
use crate::invite::Invite;
use crate::keystore::Relay;
use crate::look::{bold, color, columns, finish, ink, tail, wrap_words, Ability, Canvas, Depth, ALARM, ASH, BONE, FIELD, INK, LIME};
use crate::motion::{self, Glide, Melt, FRAME, QUICK};
use crate::protocol::MAX_USERNAME;
use crate::rings::{self, cast, Gallery, Moving, Scene, Seed};
use crate::window::{self, gather, Question, Window};
use crate::words;

/// The smallest window the pages fit in.
pub const SMALLEST: (u16, u16) = (64, 22);
/// From this width there is room for a ring next to the text.
const WITH_RING: u16 = 100;
/// While nothing moves, how often the host is listened to.
const REST: Duration = Duration::from_millis(50);

/// What you let Chatty do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allowed {
    /// Install itself (None: it is installed already, so this is not asked).
    pub install: Option<bool>,
    /// Look at the other programs and the devices of this computer for spy tools.
    pub watch: bool,
}

/// Your identity, as the pages show it.
#[derive(Clone, Debug)]
pub struct Me {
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
    /// Make ready to tie your new key to this computer: the recovery code to
    /// write down. None: the passphrase alone will open the key.
    fn recovery(&self) -> Option<Zeroizing<String>>;
    /// Whether this is that code, typed from the paper; if not, what is wrong with it.
    fn written(&self, typed: &str) -> Result<(), Trouble>;
    /// You would rather have no recovery code, so the key is not tied either.
    fn without_recovery(&self);
    /// Make your keys (unless there are some), then do what is allowed.
    /// Called again to try again: what was done already is not done twice.
    /// `doing` hears what it is busy with.
    fn make(
        &self,
        you: Option<(String, Zeroizing<String>)>,
        allowed: Allowed,
        doing: &dyn Fn(&str),
    ) -> Result<(Option<Me>, Vec<Trouble>), Trouble>;
    /// Whether this friend can be added; if not, why. For a friend you have, whose code has
    /// another address than the one you saved: the one you saved.
    fn check(&self, invite: &Invite) -> Result<Option<Relay>, Trouble>;
    /// Add a friend whose number and address you compared. An address you had for
    /// them is only replaced if it is `replacing`, the one you were shown.
    fn add(&self, invite: &Invite, replacing: Option<&Relay>) -> Result<(), Trouble>;
    /// Put your code on the clipboard; false if that is not possible here.
    fn copy(&self, code: &str) -> bool;
    /// Open your keys.
    fn unlock(&self, passphrase: Typed) -> Result<(), Trouble>;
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
    Recovery,
    Making,
    Friend,
    Compare,
    Address,
    Joined,
    Unlock,
}

/// What was asked of the host, and has come back.
enum Told {
    Doing(String),
    Recovery(Option<Zeroizing<String>>),
    Made(Box<Result<(Option<Me>, Vec<Trouble>), Trouble>>),
    Copied(bool),
    Added(Result<(), Trouble>),
    Unlocked(Result<(), Trouble>),
    Pasted(Zeroizing<String>),
}

/// Something on a page to click.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Spot {
    /// A switch or button, as `chosen` counts them.
    Choice(usize),
    /// A field on the name's page.
    Field(usize),
}

/// How the page moves: where its lights are, on their way to where they belong.
#[derive(Default)]
struct Motion {
    still: bool,
    /// The bar beside the lit switch, in pixels from the top, and its height.
    marker: Option<[Glide; 2]>,
    /// How much each button is lit, and each switch is on.
    buttons: Vec<Glide>,
    switches: Vec<Glide>,
    rings: Moving,
}

impl Motion {
    /// `glides[i]`, sent to `goal`; a new one is there already.
    fn send(glides: &mut Vec<Glide>, i: usize, goal: f32, still: bool) -> f32 {
        while glides.len() <= i {
            glides.push(Glide::new(goal, QUICK));
        }
        glides[i].goal = goal;
        if still {
            glides[i].rest();
        }
        glides[i].at
    }

    fn step(&mut self, dt: f32) -> bool {
        let lights = self.marker.iter_mut().flatten().chain(&mut self.buttons).chain(&mut self.switches);
        let moving = lights.fold(false, |moving, glide| glide.step(dt) | moving);
        self.rings.step(dt) | moving
    }
}

struct Pages {
    host: Arc<dyn Host>,
    page: Page,
    allowed: Allowed,
    /// The row or button chosen.
    chosen: usize,
    /// The keys exist already: do not ask for a name.
    known: bool,
    /// You chatted through a relay until now.
    from_relay: bool,
    name: Vec<char>,
    cursor: usize,
    /// On the name's page: 0 the name, 1 the passphrase, 2 the passphrase again.
    field: usize,
    secret: Zeroizing<String>,
    again: Zeroizing<String>,
    /// A random passphrase, if you asked for one.
    offered: Option<Zeroizing<String>>,
    /// Your recovery code, until you have typed it from the paper (that is field 1 of its page).
    recovery: Option<Zeroizing<String>>,
    /// What AltGr typed on these pages (see [`Typed`]).
    alt_gr: Zeroizing<String>,
    /// What is wrong, or happened, in one sentence.
    said: String,
    me: Option<Me>,
    troubles: Vec<Trouble>,
    copied: Option<bool>,
    code: Vec<char>,
    friend: Option<Invite>,
    /// The address you had for that friend, if their code has another.
    replacing: Option<Relay>,
    busy: Option<String>,
    told: Option<Receiver<Told>>,
    motion: Motion,
    /// What can be clicked, as last drawn, and what the mouse is over.
    spots: Vec<(Rect, Spot)>,
    over: Option<Spot>,
    /// Whether the numbers, or the addresses, match: a yes means that you compared them.
    asked: Question,
    /// The page as last drawn.
    shown: Option<Buffer>,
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
            from_relay: false,
            name: Vec::new(),
            cursor: 0,
            field: 0,
            secret: empty_secret(),
            again: empty_secret(),
            offered: None,
            recovery: None,
            alt_gr: empty_secret(),
            said: String::new(),
            me: None,
            troubles: Vec::new(),
            copied: None,
            code: Vec::new(),
            friend: None,
            replacing: None,
            busy: None,
            told: None,
            motion: Motion::default(),
            spots: Vec::new(),
            over: None,
            asked: Question::default(),
            shown: None,
            end: None,
        }
        .at(page)
    }

    fn at(mut self, page: Page) -> Pages {
        self.go(page);
        self
    }

    fn go(&mut self, page: Page) {
        (self.page, self.said) = (page, String::new());
        self.chosen = if page == Page::Allow { self.switches().len() } else { 0 };
        self.asked = if matches!(page, Page::Compare | Page::Address) { Question::asked() } else { Question::default() };
        // The lights of another page are not these.
        (self.motion.marker, self.motion.buttons, self.over) = (None, Vec::new(), None);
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
            Told::Recovery(Some(code)) => {
                self.recovery = Some(code);
                self.go(Page::Recovery);
                self.field = 0;
            }
            Told::Recovery(None) => self.make(),
            Told::Made(made) => match *made {
                Ok((me, troubles)) => {
                    self.me = me;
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
            Told::Pasted(text) => self.paste(text),
        }
        true
    }

    fn make(&mut self) {
        self.go(Page::Making);
        self.troubles.clear();
        let you = (!self.known).then(|| (self.name.iter().collect(), std::mem::replace(&mut self.secret, empty_secret())));
        self.again = empty_secret();
        self.offered = None;
        let allowed = self.allowed;
        self.ask("Making your key", move |host, doing| Told::Made(Box::new(host.make(you, allowed, doing))));
    }

    fn after_making(&mut self) {
        if self.me.is_none() {
            // Without an address on Tor there is no chat. The next start tries again.
            self.end = Some(End::Left);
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

    /// What came from the terminal at once.
    fn take(&mut self, events: Vec<Event>) {
        events.iter().filter_map(Event::as_key_event).for_each(|key| Typed::heard(&mut self.alt_gr, &key));
        for event in gather(events) {
            match event {
                Event::Key(key) if key.kind != KeyEventKind::Release => self.key(key),
                Event::Mouse(mouse) => self.mouse(mouse),
                Event::Paste(text) => self.paste(Zeroizing::new(text)),
                _ => {}
            }
        }
    }

    fn paste(&mut self, text: Zeroizing<String>) {
        if self.asked.too_soon() {
            return;
        }
        match self.page {
            Page::Unlock | Page::You if self.busy.is_none() => {
                if self.page == Page::You && self.field == 0 {
                    let name = text.split(['\t', '\r', '\n']).find(|line| !line.trim().is_empty());
                    name.unwrap_or_default().chars().for_each(|c| self.type_name(c));
                } else if !push_secret(self.typed_secret(), text.trim_end_matches(['\r', '\n'])) {
                    self.said = format!("That is too long: at most {MAX_SECRET_BYTES} bytes.");
                }
            }
            Page::Recovery if self.field == 1 => text.chars().for_each(|c| self.type_recovery(c)),
            Page::Friend => {
                self.chosen = 0;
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
        if self.asked.too_soon() {
            return;
        }
        match self.page {
            Page::Allow => self.allow_key(key.code),
            Page::You => self.you_key(key.code, control),
            Page::Recovery => self.recovery_key(key.code, control),
            Page::Making => self.making_key(key.code),
            Page::Friend => self.friend_key(key.code, control),
            Page::Compare => self.compare_key(key.code),
            Page::Address => self.address_key(key.code),
            Page::Joined if matches!(key.code, KeyCode::Enter | KeyCode::Char(' ')) => self.end = Some(End::Done),
            Page::Joined => {}
            Page::Unlock => self.unlock_key(key.code, control),
        }
    }

    /// Move the light among `count` things; whether the key does that.
    fn choose(&mut self, key: KeyCode, count: usize) -> bool {
        self.chosen = match key {
            KeyCode::Up | KeyCode::Left | KeyCode::BackTab => (self.chosen + count - 1) % count,
            KeyCode::Down | KeyCode::Right | KeyCode::Tab => (self.chosen + 1) % count,
            _ => return false,
        };
        true
    }

    /// The mouse: over something, or a click, which does what lighting it and Enter would.
    fn mouse(&mut self, mouse: MouseEvent) {
        let here = |area: &Rect| area.contains((mouse.column, mouse.row).into());
        self.over = self.spots.iter().find(|(area, _)| here(area)).map(|(_, spot)| *spot);
        match (mouse.kind, self.over) {
            (MouseEventKind::Down(MouseButton::Left), _) if self.asked.click_too_soon() => {}
            (MouseEventKind::Down(MouseButton::Left), Some(Spot::Choice(i))) => {
                self.chosen = i;
                self.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
            }
            (MouseEventKind::Down(MouseButton::Left), Some(Spot::Field(field))) => {
                while self.field > field {
                    self.back_a_field();
                }
            }
            // As terminals do, when they have the mouse to themselves.
            (MouseEventKind::Down(MouseButton::Right), _) if self.told.is_none() => {
                self.ask("", |_, _| Told::Pasted(crate::install::paste()));
            }
            _ => {}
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
            "Watch for spy tools",
            "Looks for programs and devices that could read Chatty, and closes if it finds one. Tells you of a new keyboard. Nothing leaves this computer.",
            self.allowed.watch,
        ));
        shown
    }

    /// Flip the lit switch.
    fn flip(&mut self) {
        let first = usize::from(self.allowed.install.is_none());
        match self.chosen + first {
            0 => self.allowed.install = self.allowed.install.map(|on| !on),
            _ => self.allowed.watch = !self.allowed.watch,
        }
    }

    fn allow_key(&mut self, key: KeyCode) {
        let button = self.switches().len();
        if self.choose(key, button + 1) {
            return;
        }
        match key {
            KeyCode::Enter | KeyCode::Char(' ') if self.chosen < button => self.flip(),
            KeyCode::Enter if self.known => self.make(),
            KeyCode::Enter => self.go(Page::You),
            KeyCode::Esc => self.end = Some(End::Left),
            _ => {}
        }
    }

    fn you_key(&mut self, key: KeyCode, control: bool) {
        // A click on the second button, which has a key of its own.
        let another = std::mem::take(&mut self.chosen) == 1 && key == KeyCode::Enter;
        match key {
            _ if self.field < 2 && (another || control && key == KeyCode::Char('r')) => self.make_one(),
            KeyCode::Enter | KeyCode::Tab | KeyCode::Down => self.next_field(key == KeyCode::Enter),
            KeyCode::Up | KeyCode::BackTab | KeyCode::Esc if self.field > 0 => self.back_a_field(),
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

    /// Another random name, or a random passphrase to write down and type.
    fn make_one(&mut self) {
        if self.field == 0 {
            self.name = words::username().chars().collect();
            self.cursor = self.name.len();
        } else {
            self.secret.clear();
            self.offered = Some(words::passphrase());
        }
        self.said.clear();
    }

    fn back_a_field(&mut self) {
        if self.field == 2 {
            self.secret.clear(); // it is typed twice, or not at all
        }
        self.again.clear();
        self.field = self.field.saturating_sub(1);
        self.said.clear();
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
            1 => match words::weakness(&self.secret, &self.name.iter().collect::<String>()) {
                Some(weakness) => self.said = weakness,
                None => {
                    self.field = 2;
                    self.said.clear();
                }
            },
            _ if !enter => {}
            _ if *self.again != *self.secret => {
                self.secret.clear();
                self.again.clear();
                self.field = 1;
                self.said = "Those two were not the same. Choose it again.".into();
            }
            _ => {
                self.again = empty_secret();
                self.offered = None;
                self.go(Page::Making);
                self.ask("Asking your keyring", |host, _| Told::Recovery(host.recovery()));
            }
        }
    }

    fn recovery_key(&mut self, key: KeyCode, control: bool) {
        if self.choose(key, 2) {
            return;
        }
        match (self.field, key) {
            (0, KeyCode::Enter) if self.chosen == 0 => self.recovery_field(1),
            (0, KeyCode::Enter) => {
                self.host.without_recovery();
                self.recovery = None;
                self.make();
            }
            (0, _) => {}
            (_, KeyCode::Esc) => self.recovery_field(0),
            (_, KeyCode::Enter) if self.chosen == 1 => self.recovery_field(0),
            (_, KeyCode::Enter) => {
                let typed = Zeroizing::new(self.code.iter().collect::<String>());
                match self.host.written(&typed) {
                    Ok(()) => {
                        (self.recovery, self.code) = (None, Vec::new());
                        self.make();
                    }
                    Err(why) => self.said = why,
                }
            }
            (_, KeyCode::Char('u')) if control => self.code.clear(),
            (_, KeyCode::Backspace) => {
                self.code.pop();
                self.said.clear();
            }
            (_, KeyCode::Char(c)) if !control => self.type_recovery(c),
            _ => {}
        }
    }

    /// 0: the code is shown. 1: it is gone, and typed from the paper.
    fn recovery_field(&mut self, field: usize) {
        (self.field, self.chosen, self.code) = (field, 0, Vec::new());
        self.said.clear();
    }

    fn type_recovery(&mut self, c: char) {
        if self.code.len() < 64 && !c.is_control() {
            self.code.push(c);
            self.chosen = 0;
            self.said.clear();
        }
    }

    fn making_key(&mut self, key: KeyCode) {
        if self.busy.is_some() || self.troubles.is_empty() {
            return;
        }
        if self.choose(key, 2) {
            return;
        }
        match key {
            KeyCode::Enter if self.chosen == 0 => self.make(),
            KeyCode::Enter => self.after_making(),
            _ => {}
        }
    }

    fn friend_key(&mut self, key: KeyCode, control: bool) {
        if self.choose(key, 2) {
            return;
        }
        match key {
            KeyCode::Enter if self.chosen == 1 => {
                if self.busy.is_none() {
                    self.copied = None;
                    self.copy();
                }
                self.chosen = 0;
            }
            KeyCode::Enter if self.code.is_empty() => self.end = Some(End::Done),
            KeyCode::Enter => self.try_code(),
            KeyCode::Char('u') if control => self.code.clear(),
            KeyCode::Backspace => {
                self.code.pop();
            }
            KeyCode::Esc => {
                self.code.clear();
                self.said.clear();
            }
            KeyCode::Char(c) if !control && !c.is_whitespace() && self.code.len() < 4096 => {
                self.code.push(c);
                self.chosen = 0;
                self.said.clear();
            }
            _ => {}
        }
    }

    /// Read the friend's code; if it is one, on to comparing numbers.
    fn try_code(&mut self) {
        let typed: String = self.code.iter().collect();
        let read = Invite::decode(&typed).map_err(|_| "That is not a whole code. Copy all of it: it starts with \"chatty\".".to_owned());
        match read.and_then(|invite| self.host.check(&invite).map(|replacing| (invite, replacing))) {
            Ok((invite, replacing)) => {
                (self.friend, self.replacing) = (Some(invite), replacing);
                self.code.clear();
                self.go(Page::Compare);
            }
            Err(why) => self.said = why,
        }
    }

    fn compare_key(&mut self, key: KeyCode) {
        let Some(friend) = &self.friend else { return };
        let name = friend.username.clone();
        if self.choose(key, 2) {
            return;
        }
        match key {
            KeyCode::Enter if self.chosen == 1 => self.go(Page::Address),
            KeyCode::Enter => {
                self.leave_friend(format!(
                    "{name} was not added: the number did not match. Ask them to send their code again, another way."
                ));
            }
            KeyCode::Esc => self.leave_friend(String::new()),
            _ => {}
        }
    }

    fn address_key(&mut self, key: KeyCode) {
        if self.busy.as_ref().is_some_and(|b| !b.is_empty()) {
            return;
        }
        let Some(friend) = self.friend.clone() else { return };
        if self.choose(key, 2) {
            return;
        }
        match key {
            KeyCode::Enter if self.chosen == 1 => {
                let replacing = self.replacing.clone();
                self.ask("Adding your friend", move |host, _| Told::Added(host.add(&friend, replacing.as_ref())));
            }
            KeyCode::Enter if self.replacing.is_some() => {
                self.leave_friend(format!("You keep the address you had for {}.", friend.username));
            }
            KeyCode::Enter => {
                self.leave_friend(format!(
                    "{} was not added: the address did not match. Ask them to send their code again, another way.",
                    friend.username
                ));
            }
            KeyCode::Esc => self.leave_friend(String::new()),
            _ => {}
        }
    }

    /// Back to where codes are swapped, without adding the friend.
    fn leave_friend(&mut self, said: String) {
        (self.friend, self.replacing) = (None, None);
        self.go(Page::Friend);
        self.said = said;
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
                let typed = Typed { text: std::mem::replace(&mut self.secret, empty_secret()), alt_gr: self.alt_gr.clone() };
                self.ask("Unlocking", move |host, _| Told::Unlocked(host.unlock(typed)));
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
            Page::Recovery => 0.60,
            Page::Making if self.me.is_none() => 0.60,
            Page::Unlock if self.busy.is_some() => 1.1,
            Page::Unlock => 0.24 + 0.02 * self.secret.chars().count().min(12) as f32,
            _ => 1.1,
        }
    }

    /// What decides how the page looks as a whole: when it changes, the old page melts into the new.
    fn shape(&self) -> (Page, usize, usize, bool, bool) {
        (self.page, self.field, self.troubles.len(), self.said.is_empty(), self.offered.is_some())
    }

    fn scene(&self) -> Scene {
        // Before there is a key there is only dust, of no one's shape.
        const NOBODY: Seed = [0x5e, 0x21, 0xa7, 0xc3, 0x48, 0xd9, 0x0b, 0x64];
        let mine = self.me.as_ref().map_or(NOBODY, |me| rings::seed(&me.key));
        match (self.page, &self.friend) {
            (Page::Joined, Some(friend)) => Scene::Linked(mine, rings::seed(&friend.key)),
            (Page::Compare | Page::Address, Some(friend)) => Scene::Apart(mine, rings::seed(&friend.key)),
            // Someone still to come.
            (Page::Friend, _) => Scene::Apart(mine, NOBODY.map(|b| b.rotate_left(3) ^ 0x35)),
            _ => Scene::One(mine),
        }
    }

    fn render(&mut self, buf: &mut Buffer, gallery: &Gallery, ability: Ability) {
        let area = buf.area;
        let mut canvas = Canvas { buf };
        canvas.clear();
        let width = self.text_width(area, ability);
        if width < area.width {
            let space = Rect { x: width, width: area.width - width - 1, ..area };
            let mut places = self.scene().places(space.width, space.height);
            let waiting = self.page == Page::Friend;
            for place in &mut places {
                place.solid = if place.friend && waiting { 0.24 } else { self.wanted() };
            }
            self.motion.rings.show(&places, space.width, space.height, self.motion.still);
            cast(&mut canvas, space, &self.motion.rings.now(gallery), ability.braille, &|_| 1.1);
        }
        let mut motion = std::mem::take(&mut self.motion);
        let roomy = area.height >= 30;
        let mut sheet = Sheet {
            x: if area.width >= WITH_RING { 8 } else { 4 },
            y: if roomy { 3 } else { 1 },
            width: 0,
            // On a tall window the page is not stretched: what belongs together stays together.
            bottom: i32::from(area.height.min(36)),
            roomy,
            canvas,
            motion: &mut motion,
            spots: Vec::new(),
            over: self.over,
        };
        sheet.width = i32::from(width) - sheet.x - 3;
        match self.page {
            Page::Allow => self.draw_allow(&mut sheet),
            Page::You => self.draw_you(&mut sheet),
            Page::Recovery => self.draw_recovery(&mut sheet),
            Page::Making => self.draw_making(&mut sheet),
            Page::Friend => self.draw_friend(&mut sheet),
            Page::Compare => self.draw_compare(&mut sheet),
            Page::Address => self.draw_address(&mut sheet),
            Page::Joined => self.draw_joined(&mut sheet),
            Page::Unlock => self.draw_unlock(&mut sheet),
        }
        self.spots = sheet.spots;
        self.motion = motion;
        finish(buf, ability.depth);
    }

    /// How wide the text's side of the window is; the ring has the rest.
    fn text_width(&self, area: Rect, ability: Ability) -> u16 {
        if area.width >= WITH_RING && ability.depth == Depth::Full {
            area.width * 9 / 20 + 6
        } else {
            area.width
        }
    }

    fn draw_allow(&self, s: &mut Sheet) {
        if self.from_relay {
            s.title("Chatty now needs no relay", "It connects you to friends directly, over Tor. Swap new codes once.");
        } else {
            s.title("Chatty", "Private chat with friends, over Tor. Chatty gets Tor for you.");
        }
        let switches = self.switches();
        let count = switches.len();
        for (i, (name, what, on)) in switches.into_iter().enumerate() {
            let rows = wrap_words(what, (s.width - 12).clamp(20, 44) as usize);
            let height = 1 + rows.len() as i32;
            if i == self.chosen {
                s.marker(height);
            }
            let slid = Motion::send(&mut s.motion.switches, i, if on { 1.0 } else { 0.0 }, s.motion.still);
            s.canvas.switch(s.x, s.y, on, slid);
            let lit = i == self.chosen || s.over == Some(Spot::Choice(i));
            s.canvas.text(s.x + 12, s.y, name, bold(if lit { LIME } else { BONE }));
            for (j, row) in rows.iter().enumerate() {
                s.canvas.text(s.x + 12, s.y + 1 + j as i32, row, ink(ASH));
            }
            s.spot(s.x - 3, s.y, s.width.min(56) + 3, height, Spot::Choice(i));
            s.y += height + if s.roomy { 2 } else { 1 };
        }
        if self.chosen == count {
            s.motion.marker = None;
        }
        let after = s.buttons(&["Continue"], count, self.chosen);
        s.hint(after, if self.chosen < count { "Enter switches it" } else { "Enter, or ↑ ↓ to change" });
    }

    fn draw_you(&self, s: &mut Sheet) {
        s.title("What should friends call you?", "Friends see it. It need not be your real name.");
        s.y += 1;
        s.spot(s.x, s.y - 1, s.width.min(46), 3, Spot::Field(0));
        let name = if self.field == 0 { Some(self.cursor) } else { None };
        s.typing(&self.name, name);
        s.y += if s.roomy { 5 } else { 3 };
        if self.field > 0 {
            s.canvas.text(s.x, s.y, if self.field == 1 { "Choose a passphrase" } else { "Type it once more" }, bold(BONE));
            let gap = if s.roomy { 2 } else { 1 };
            s.canvas.text(s.x, s.y + gap, "It locks your keys. You type it at each start. No reset.", ink(ASH));
            s.y += if s.roomy { 5 } else { 3 };
            s.secret(if self.field == 1 { &self.secret } else { &self.again });
            s.y += 2;
        }
        s.say(&self.said);
        if let (1, Some(offered)) = (self.field, &self.offered) {
            s.canvas.text(s.x, s.y, "Write this down on paper, then type it above:", ink(ASH));
            s.y = s.canvas.paragraph(s.x, s.y + 1, s.width.min(60) as usize, offered, bold(LIME));
        }
        let after = match self.field {
            0 => s.buttons(&["Continue", "Another name"], 0, 0),
            1 => s.buttons(&["Continue", "Make one for me"], 0, 0),
            _ => s.buttons(&["Continue"], 0, 0),
        };
        s.hint(after, if self.field < 2 { "or Ctrl-R" } else { "Enter" });
    }

    fn draw_recovery(&self, s: &mut Sheet) {
        let width = s.width.min(60) as usize;
        if self.field == 0 {
            s.title("Write down your recovery code", "On paper, kept away from this computer.");
            let code = self.recovery.as_deref().map_or("", String::as_str);
            for half in [code.get(..19), code.get(20..)].into_iter().flatten() {
                s.canvas.text(s.x, s.y, half, bold(LIME));
                s.y += if s.roomy { 2 } else { 1 };
            }
            s.y += 1;
            let text = "Your key is tied to this computer: a stolen copy of it can't be opened elsewhere. For a new computer you \
                        need a copy of your Chatty folder, this code and your passphrase. The code is shown only now.";
            s.y = s.canvas.paragraph(s.x, s.y, width, text, ink(ASH));
            let after = s.buttons(&["I wrote it down", "Go without"], 0, self.chosen);
            s.hint(after, "← →  Enter");
            return;
        }
        s.title("Type your recovery code", "From the paper, to be sure it is right.");
        s.y += 1;
        s.typing(&self.code, Some(self.code.len()));
        s.y += 3;
        s.say(&self.said);
        let after = s.buttons(&["Continue", "Show it again"], 0, self.chosen);
        s.hint(after, "← →  Enter");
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
        let without = if self.me.is_some() { "Go on without it" } else { "Close Chatty" };
        let after = s.buttons(&["Try again", without], 0, self.chosen);
        s.hint(after, "← →  Enter");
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
        s.buttons(&[if self.code.is_empty() { "Not now" } else { "Continue" }, "Copy my code again"], 0, self.chosen);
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
        let after = s.buttons(&["No", "Yes, it matches"], 0, self.chosen);
        s.hint(after, "← →  Enter");
    }

    /// The safety number doesn't cover the address in a code: it is compared by itself.
    fn draw_address(&self, s: &mut Sheet) {
        let (Some(me), Some(friend)) = (&self.me, &self.friend) else { return };
        let (name, Some(address)) = (&friend.username, friend.inbox()) else { return };
        let width = s.width.min(60) as usize;
        let gap = if s.roomy { 3 } else { 2 };
        let line = |s: &mut Sheet, label: &str, what: &str, style| {
            s.canvas.text(s.x, s.y, label, ink(ASH));
            s.canvas.text(s.x, s.y + 1, what, style);
            s.y += 1 + gap;
        };
        let answers = match &self.replacing {
            Some(before) => {
                s.title(&format!("{name} has a new address"), &format!("Ask {name} on the call if this is right."));
                // The same address with another certificate would look the same.
                let certificate = |address: &Relay| match &address.fingerprint {
                    Some(fingerprint) if before.host == friend.inbox().map_or("", |new| &new.host) => {
                        format!("{}, certificate {}", address_ends(address), hex::encode(&fingerprint[..4]))
                    }
                    _ => address_ends(address),
                };
                line(s, "How it starts and ends, in this code:", &certificate(address), bold(BONE));
                line(s, "The one you had:", &certificate(before), ink(BONE));
                let text = format!(
                    "If {name} has not set up Chatty again, someone may have changed the code on its way to you. Keep the old one then."
                );
                s.y = s.canvas.paragraph(s.x, s.y, width, &text, ink(ASH));
                ["Keep the old one", "Use the new one"]
            }
            None => {
                s.title(&format!("Is this {name}'s address?"), &format!("{name} reads you how it starts and ends."));
                line(s, &format!("{name}'s address on Tor:"), &address_ends(address), bold(BONE));
                if let Some(own) = Invite::decode(&me.code).ok().as_ref().and_then(Invite::inbox) {
                    line(s, &format!("Then read yours to {name}:"), &address_ends(own), ink(LIME));
                }
                let text = format!("Is {name} past this page? Then the command \"chatty direct\" shows it to them.");
                s.y = s.canvas.paragraph(s.x, s.y, width, &text, ink(ASH));
                ["No", "Yes, it matches"]
            }
        };
        let after = s.buttons(&answers, 0, self.chosen);
        s.hint(after, "← →  Enter");
    }

    fn draw_joined(&self, s: &mut Sheet) {
        let name = self.friend.as_ref().map_or("", |f| &f.username);
        s.title(&format!("You and {name} are connected"), "Only the two of you can read what you write.");
        s.y += 1;
        let text =
            format!("Has {name} added your code too? Once they have, you can write to each other whenever you both have Chatty open.");
        s.y = s.canvas.paragraph(s.x, s.y, s.width.min(48) as usize, &text, ink(ASH));
        let after = s.buttons(&["Start chatting"], 0, 0);
        s.hint(after, "Enter");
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
        let after = s.buttons(&["Open"], 0, 0);
        s.hint(after, "Enter");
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
    motion: &'a mut Motion,
    spots: Vec<(Rect, Spot)>,
    over: Option<Spot>,
}

impl Sheet<'_> {
    /// What is drawn here can be clicked.
    fn spot(&mut self, x: i32, y: i32, width: i32, height: i32, spot: Spot) {
        let cell = |v: i32| v.clamp(0, u16::MAX.into()) as u16;
        self.spots.push((Rect::new(cell(x), cell(y), cell(width), cell(height)), spot));
    }

    /// The bar beside what is lit, here and `height` rows high: it slides over from where it was.
    fn marker(&mut self, height: i32) {
        let goals = [self.y as f32 * 2.0, height as f32 * 2.0];
        let glides = self.motion.marker.get_or_insert_with(|| goals.map(|goal| Glide::new(goal, QUICK)));
        for (glide, goal) in glides.iter_mut().zip(goals) {
            glide.goal = goal;
            if self.motion.still {
                glide.rest();
            }
        }
        let [top, tall] = glides.map(|glide| glide.at.round() as i32);
        self.canvas.block(self.x - 3, top, 1, tall, LIME);
    }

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

    /// The buttons at the bottom, the first of them choice number `first`; returns the column after them.
    fn buttons(&mut self, buttons: &[&str], first: usize, chosen: usize) -> i32 {
        let (mut x, y) = (self.x, self.button_row());
        for (i, text) in buttons.iter().enumerate() {
            let spot = Spot::Choice(first + i);
            let lit = Motion::send(&mut self.motion.buttons, i, if first + i == chosen { 1.0 } else { 0.0 }, self.motion.still);
            let after = self.canvas.button(x, y, text, lit, self.over == Some(spot));
            self.spot(x, y - 1, after - x, 3, spot);
            x = after + 2;
        }
        x + 1
    }

    /// Which keys to press, after the buttons.
    fn hint(&mut self, x: i32, keys: &str) {
        self.canvas.text(x, self.button_row(), keys, ink(ASH));
    }
}

/// Whether the pages can be shown in this terminal, as it is now.
pub fn fits() -> bool {
    crossterm::terminal::size().is_ok_and(|(width, height)| width >= SMALLEST.0 && height >= SMALLEST.1)
}

/// The first run. `known`: the keys exist, so only what is missing is asked.
/// It starts from a random name.
pub fn first_run(host: Arc<dyn Host>, allowed: Allowed, known: bool, from_relay: bool) -> std::io::Result<End> {
    let mut pages = Pages::new(host, Page::Allow, known, allowed);
    pages.from_relay = from_relay;
    pages.name = words::username().chars().collect();
    pages.cursor = pages.name.len();
    show(pages)
}

/// Ask for the passphrase until it opens your keys, or you leave.
pub fn unlock(host: Arc<dyn Host>) -> std::io::Result<End> {
    show(Pages::new(host, Page::Unlock, true, Allowed { install: None, watch: false }))
}

fn show(mut pages: Pages) -> std::io::Result<End> {
    let ability = Ability::here();
    let gallery = Gallery::new(|| {}); // looked at again every frame
    pages.motion.still = motion::still() || ability.depth == Depth::None;
    let mut window = Window::open()?;
    let result = run(&mut pages, &mut window, &gallery, ability);
    // On to the chat: it takes over from what is shown.
    let done = result.is_ok() && pages.end == Some(End::Done);
    if let Some(shown) = pages.shown.take().filter(|_| done && !pages.motion.still) {
        let left = pages.text_width(shown.area, ability);
        window::leave(window::Last { shown, rings: std::mem::take(&mut pages.motion.rings), left });
    }
    window.close(done);
    result.map(|()| pages.end.unwrap_or(End::Left))
}

fn run(pages: &mut Pages, window: &mut Window, gallery: &Gallery, ability: Ability) -> std::io::Result<()> {
    let mut melt: Option<Melt> = None;
    let mut shape = pages.shape();
    let mut last = Instant::now();
    let mut changed = true;
    while pages.end.is_none() {
        let dt = last.elapsed().as_secs_f32();
        last = Instant::now();
        changed |= pages.hear();
        // Rested until now: what starts to move starts with this frame.
        let mut moving = pages.motion.step(dt) | gallery.busy();
        if let Some(on) = &mut melt {
            moving = true;
            if !on.step(dt) {
                melt = None;
            }
        }
        if shape != pages.shape() {
            shape = pages.shape();
            melt = pages.shown.as_ref().filter(|_| !pages.motion.still).map(|before| {
                let width = pages.text_width(before.area, ability);
                Melt::new(before, Rect { width, ..before.area }, true)
            });
        }
        // While your code is not on the clipboard, the terminal has the mouse, to select it with.
        window.mouse(!(pages.page == Page::Friend && pages.copied == Some(false)));
        if changed || moving {
            window.draw(|buf| {
                pages.render(buf, gallery, ability);
                if let Some(melt) = &melt {
                    melt.lay(buf);
                }
                pages.shown = Some(buf.clone());
            })?;
        }
        let wait = if changed || moving { FRAME.saturating_sub(last.elapsed()) } else { REST };
        changed = false;
        let mut events = Vec::new();
        while event::poll(if events.is_empty() { wait } else { Duration::from_millis(u64::from(events.len() > 3) * 5) })? {
            events.push(event::read()?);
            if events.len() >= 8192 {
                break;
            }
        }
        if events.is_empty() {
            continue;
        }
        changed = true;
        if !moving {
            last = Instant::now();
        }
        pages.take(events);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
