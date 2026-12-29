// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The pages before the chat, in Chatty's own window: the first start, unlocking, a recovery code, and what has to be asked
//! or said on the way. Buttons take the place of the terminal's keys; what the pages lead to is done by the same [`Host`].
//!
//! Each page is a column in the middle of the window. One that is longer than the window scrolls, also after the keyboard.
//! What agrees to something that can't be taken back is never lit as a page comes, so Enter alone never agrees.

use std::io;
use std::sync::Arc;
use std::time::Instant;

use secret_input::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use zeroize::Zeroizing;

use super::{Allowed, End, Host, Me, Trouble};
use crate::app::Guard;
use crate::cli::{empty_secret, push_secret, Typed, MAX_SECRET_BYTES};
use crate::surface::{colors, FromWindow, Picture, Pointer, Weight};
use crate::ui::theme::*;
use crate::ui::{at, Box as Place, Button, Did, Field, Hands, Sheet, Window};
use crate::window::Question;
use crate::words;

/// Between the parts of a page.
const BETWEEN: i32 = 16;
/// A group of a recovery code.
const GROUP: i32 = 75;
/// Who asks for permission.
const SYSTEM: &str = if cfg!(windows) { "Windows" } else { "Your system" };

/// Where your programs are.
const MENU_NAME: &str = if cfg!(windows) { "Start menu" } else { "programs" };

/// What the pages in the window lead to besides.
pub trait Own: Host {
    /// Chatty Guard, as far as it can be known before your keys are open.
    fn guard(&self) -> Guard;
    /// What turning it on takes here.
    fn takes(&self) -> Takes;
    /// Turn it on: you agreed. True: Chatty restarts now. An error: why it is not all on. What needs no permission is.
    fn enable(&self) -> Result<bool, Trouble>;
    /// What you let Chatty do so far.
    fn allowed(&self) -> Allowed;
    /// Whether there are keys now: then a name and passphrase are not asked for again.
    fn is_made(&self) -> bool;
    /// What a recovery code would open here.
    fn recovers(&self) -> Result<Recovers, Trouble>;
    /// Open your keys with the code from the paper. `untie`: from then on your passphrase alone opens them.
    fn recover(&self, code: &str, passphrase: Typed, untie: bool) -> Result<(), Trouble>;
    /// Some: a file says that you don't want Chatty to look for spy tools, and it has not. This has it look.
    fn looks(&self) -> Option<Looks>;
    /// The name of the profile, if it is not the usual one.
    fn profile(&self) -> Option<String>;
}

/// What it takes to turn Chatty Guard on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Takes {
    /// The permission of an administrator, and a restart.
    pub permission: bool,
    /// It has a kernel guard here.
    pub kernel: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recovers {
    /// There is no key: your old Chatty folder belongs here.
    NoFolder(String),
    /// Your passphrase alone opens it.
    Alone,
    Tied {
        /// No keyring here, so it can't be tied to this computer.
        untie: bool,
    },
}

/// A question that has to be answered before Chatty goes on.
#[derive(Clone, Debug)]
pub struct Asked {
    pub title: String,
    pub text: Vec<String>,
    /// The careful answer. It comes first, and Enter gives it.
    pub no: &'static str,
    pub yes: &'static str,
}

/// What came of asking for the passphrase of another profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Met {
    Opened,
    Skipped,
    Left,
}

/// Whether a passphrase opens another profile; if not, why.
pub type Opens = Arc<dyn Fn(Typed) -> Result<(), Trouble> + Send + Sync>;

/// Looks for spy tools, from now on; if one runs, what it is.
pub type Looks = Arc<dyn Fn() -> Result<(), Trouble> + Send + Sync>;

/// The first start. `known`: the keys exist, so only what is missing is done.
pub fn first_run(window: &mut Window, host: Arc<dyn Own>, known: bool) -> io::Result<End> {
    let mut pages = Pages::new(Some(host), Page::First);
    pages.name.set(&words::username());
    if known {
        pages.make();
    }
    show(pages, window)
}

/// Ask for the passphrase until it opens your keys, or you leave.
pub fn unlock(window: &mut Window, host: Arc<dyn Own>) -> io::Result<End> {
    show(Pages::new(Some(host), Page::Unlock), window)
}

/// Whether you say yes. Closing the window is a no.
pub fn question(window: &mut Window, asked: Asked) -> io::Result<bool> {
    let mut pages = Pages::new(None, Page::Question);
    pages.asked = Some(asked);
    Ok(show(pages, window)? == End::Done)
}

/// The passphrase of your profile `name`, until it `opens` that or you would rather not. `looks`: as in [`Own::looks`].
pub fn other(window: &mut Window, name: &str, looks: Option<Looks>, opens: Opens) -> io::Result<Met> {
    let mut pages = Pages::new(None, Page::Other);
    (pages.other, pages.opens, pages.looks) = (name.to_owned(), Some(opens), looks);
    let end = run_in(&mut pages, window)?;
    Ok(match end {
        End::Left => Met::Left,
        End::Done if pages.skipped => Met::Skipped,
        End::Done => Met::Opened,
    })
}

/// Why Chatty ends, until you close it.
pub fn trouble(window: &mut Window, text: &str) -> io::Result<()> {
    let mut pages = Pages::new(None, Page::Trouble);
    pages.troubles = vec![text.to_owned()];
    show(pages, window).map(|_| ())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    First,
    Guard,
    /// Chatty Guard is on, and Chatty is about to start anew.
    Restarts,
    /// Your recovery code, to write down.
    Code,
    /// The same, typed from the paper.
    CodeBack,
    Making,
    Unlock,
    Recover,
    NoFolder,
    /// A spy tool runs: before a passphrase is typed.
    Look,
    /// Whether the passphrase alone may open your key from now on.
    Untie,
    Other,
    Question,
    Trouble,
}

/// What can be used on the pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tap {
    Name,
    Secret,
    Again,
    Code,
    /// To the page of Chatty Guard.
    Guard,
    Enable,
    Start,
    HaveCode,
    Back,
    Wrote,
    Without,
    Check,
    Retry,
    GoOn,
    Open,
    Skip,
    LookFirst,
    Unwatched,
    No,
    Yes,
    Close,
}

/// Where a page scrolls by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum To {
    /// What the keyboard has lit.
    Lit,
    /// What was just said.
    Said,
}

/// What the host has done.
enum Told {
    Doing(String),
    Looked(Result<(), Trouble>),
    Guarded(Result<bool, Trouble>),
    Recovery(Option<Zeroizing<String>>),
    Made(Box<Result<(Option<Me>, Vec<Trouble>), Trouble>>),
    Unlocked(Result<(), Trouble>),
}

struct Pages {
    /// None: the page only asks, or says something.
    host: Option<Arc<dyn Own>>,
    page: Page,
    hands: Hands<Tap>,
    name: Field,
    secret: Field,
    again: Field,
    code: Field,
    /// What an older Chatty missed of the passphrase (see [`Typed`]).
    alt_gr: Zeroizing<String>,
    /// Your name and passphrase, from the first page until your keys are made.
    you: Option<(String, Zeroizing<String>)>,
    /// Your recovery code, until you have typed it from the paper.
    shown: Zeroizing<String>,
    guard: Guard,
    /// Why it is not all on.
    guard_said: String,
    takes: Takes,
    /// Chatty is not among your programs yet, and will be.
    installs: bool,
    profile: Option<String>,
    /// A recovery code would help: the last passphrase did not open a key that is tied to a computer.
    code_helps: bool,
    untie: bool,
    folder: String,
    asked: Option<Asked>,
    /// The other profile, and what tells whether a passphrase is its.
    other: String,
    opens: Option<Opens>,
    skipped: bool,
    /// Chatty has not looked for spy tools, as a file says that you don't want it to. This has it look.
    looks: Option<Looks>,
    /// The page that you were on as it found one.
    then: Page,
    troubles: Vec<Trouble>,
    /// There is an address on Tor, so there can be a chat.
    reachable: bool,
    /// What is wrong, in a sentence.
    said: String,
    /// It is only to be known: nothing is wrong.
    quiet: bool,
    busy: Option<String>,
    told: Option<UnboundedReceiver<Told>>,
    /// Keys and clicks that were meant for what was there before don't count.
    early: Question,
    /// The page is not on the screen yet.
    unseen: bool,
    scroll: i32,
    /// Scroll there.
    follow: Option<To>,
    /// The last action came from Enter in a field.
    entered: bool,
    size: (u16, u16),
    /// The page is not as it was last shown.
    changed: bool,
    /// The window is to forget what it showed.
    wipes: bool,
    end: Option<End>,
}

impl Pages {
    fn new(host: Option<Arc<dyn Own>>, page: Page) -> Pages {
        let mut pages = Pages {
            page,
            hands: Hands::default(),
            name: Field::plain(),
            secret: Field::secret(MAX_SECRET_BYTES),
            again: Field::secret(MAX_SECRET_BYTES),
            code: Field::plain(),
            alt_gr: empty_secret(),
            you: None,
            shown: Zeroizing::default(),
            guard: Guard::Off,
            guard_said: String::new(),
            takes: host.as_ref().map_or(Takes { permission: false, kernel: false }, |host| host.takes()),
            installs: false,
            profile: host.as_ref().and_then(|host| host.profile()),
            code_helps: false,
            untie: false,
            folder: String::new(),
            asked: None,
            other: String::new(),
            opens: None,
            skipped: false,
            looks: None,
            then: page,
            troubles: Vec::new(),
            reachable: false,
            said: String::new(),
            quiet: false,
            busy: None,
            told: None,
            early: Question::default(),
            unseen: true,
            scroll: 0,
            follow: None,
            entered: false,
            size: (0, 0),
            changed: true,
            wipes: false,
            end: None,
            host,
        };
        pages.arrive();
        pages
    }

    fn go(&mut self, page: Page) {
        self.leave();
        self.page = page;
        self.arrive();
    }

    /// What is secret goes with its page, here and in the window.
    fn leave(&mut self) {
        let secrets = matches!(self.page, Page::First | Page::Code | Page::CodeBack | Page::Unlock | Page::Recover | Page::Other);
        self.wipes |= secrets && !self.unseen;
        for field in [&mut self.secret, &mut self.again, &mut self.code] {
            field.clear();
        }
        self.alt_gr = empty_secret();
    }

    fn arrive(&mut self) {
        self.hands.forget();
        self.early = if self.waits() { Question::asked() } else { Question::default() };
        (self.unseen, self.scroll, self.follow, self.changed) = (true, 0, None, true);
        (self.said, self.quiet) = (String::new(), false);
        if let Some(host) = &self.host {
            match self.page {
                Page::First => (self.guard, self.installs) = (host.guard(), host.allowed().install),
                Page::Unlock | Page::Recover => (self.guard, self.looks) = (host.guard(), host.looks()),
                _ => {}
            }
        }
    }

    /// Whether the page asks something that a key or click meant for the last one must not answer.
    fn waits(&self) -> bool {
        matches!(self.page, Page::Question | Page::Look | Page::Untie | Page::Guard | Page::Code)
    }

    fn finish(&mut self, end: End) {
        self.leave();
        (self.you, self.shown) = (None, Zeroizing::default());
        self.end = Some(end);
    }

    /// Say what is wrong, with the keyboard where it can be put right.
    fn wrong(&mut self, place: Tap, why: impl Into<String>) {
        (self.said, self.quiet) = (why.into(), false);
        self.hands.go_to(Some(place));
        self.follow = Some(if self.said.is_empty() { To::Lit } else { To::Said });
    }

    // --- the host ------------------------------------------------------------------

    /// Have the host do something in a thread of its own; what it says is heard in `hear`.
    fn ask(&mut self, doing: &str, work: impl FnOnce(&dyn Own, &dyn Fn(&str)) -> Told + Send + 'static) {
        if let Some(host) = self.host.clone() {
            self.have(doing, move |doing| work(host.as_ref(), doing));
        }
    }

    fn have(&mut self, doing: &str, work: impl FnOnce(&dyn Fn(&str)) -> Told + Send + 'static) {
        let (tell, told) = unbounded_channel();
        (self.busy, self.told) = (Some(doing.to_owned()), Some(told));
        self.said.clear();
        // Nothing can be used until there is an answer.
        self.hands.forget();
        std::thread::spawn(move || {
            let result = work(&|text| {
                let _ = tell.send(Told::Doing(text.to_owned()));
            });
            let _ = tell.send(result);
        });
    }

    /// `news`: None if the thread ended without an answer.
    fn hear(&mut self, news: Option<Told>) {
        self.changed = true;
        let news = match news {
            Some(Told::Doing(text)) => return self.busy = Some(text),
            news => news,
        };
        (self.told, self.busy) = (None, None);
        match news {
            Some(Told::Doing(_)) => {}
            None => {
                self.go(Page::Trouble);
                self.troubles = vec!["Something went wrong. Close Chatty and open it again.".into()];
            }
            Some(Told::Looked(Ok(()))) => {
                if self.page == Page::Look {
                    self.go(self.then);
                }
                self.looks = None;
                self.guard = self.host.as_ref().map_or(Guard::Off, |host| host.guard());
                (self.said, self.quiet) = ("Chatty looked, and found no spy tools.".into(), true);
            }
            Some(Told::Looked(Err(why))) => {
                self.go(Page::Look);
                self.said = why;
            }
            Some(Told::Guarded(Ok(true))) => self.go(Page::Restarts),
            Some(Told::Guarded(done)) => {
                self.guard_said = done.err().unwrap_or_default();
                self.go(Page::First);
            }
            Some(Told::Recovery(Some(code))) => {
                self.shown = code;
                self.go(Page::Code);
            }
            Some(Told::Recovery(None)) => self.make(),
            Some(Told::Made(made)) => self.made(*made),
            Some(Told::Unlocked(Ok(()))) => self.finish(End::Done),
            Some(Told::Unlocked(Err(why))) => {
                self.code_helps = self.page == Page::Unlock && self.recovers().is_ok_and(|found| matches!(found, Recovers::Tied { .. }));
                self.wrong(Tap::Secret, why);
            }
        }
    }

    fn made(&mut self, made: Result<(Option<Me>, Vec<Trouble>), Trouble>) {
        match made {
            Ok((me, troubles)) => (self.reachable, self.troubles) = (me.is_some(), troubles),
            Err(why) if self.host.as_ref().is_some_and(|host| host.is_made()) => (self.reachable, self.troubles) = (false, vec![why]),
            Err(why) => {
                self.go(Page::First);
                return self.wrong(Tap::Secret, why);
            }
        }
        if !self.reachable && self.troubles.is_empty() {
            self.troubles = vec!["You have no address on Tor yet, so friends can't reach you.".into()];
        }
        if self.troubles.is_empty() {
            self.finish(End::Done);
        }
    }

    fn make(&mut self) {
        self.go(Page::Making);
        self.troubles.clear();
        self.shown = Zeroizing::default();
        let you = self.you.take();
        self.ask("Making your key", move |host, doing| Told::Made(Box::new(host.make(you, host.allowed(), doing))));
    }

    fn recovers(&self) -> Result<Recovers, Trouble> {
        self.host.as_ref().map_or(Ok(Recovers::Alone), |host| host.recovers())
    }

    // --- what happens in the window --------------------------------------------------

    fn take(&mut self, what: FromWindow) {
        match what {
            FromWindow::Closed => self.finish(End::Left),
            FromWindow::Size { .. } => self.changed = true,
            FromWindow::Key(key) if key.kind != KeyEventKind::Release => self.key(&key),
            FromWindow::Typed(text) => self.typed(&text),
            FromWindow::Pasted(text) => self.pasted(&text),
            FromWindow::Pointer { what, x, y } => self.pointer(what, x, y),
            FromWindow::Shown(_) if self.unseen => {
                self.unseen = false;
                if self.waits() {
                    self.early = Question::asked();
                }
            }
            _ => {}
        }
    }

    /// The field that is typed into.
    fn field(&mut self) -> Option<&mut Field> {
        if self.busy.is_some() {
            return None;
        }
        match self.hands.focus().filter(|_| self.hands.in_field())? {
            Tap::Name => Some(&mut self.name),
            Tap::Secret => Some(&mut self.secret),
            Tap::Again => Some(&mut self.again),
            Tap::Code => Some(&mut self.code),
            _ => None,
        }
    }

    fn key(&mut self, key: &KeyEvent) {
        let scrolls = matches!(key.code, KeyCode::PageUp | KeyCode::PageDown);
        if self.early.too_soon() || (self.busy.is_some() && !scrolls) {
            return; // (what is being checked is not started twice)
        }
        if self.field().is_some_and(|field| field.key(key)) {
            return self.edited();
        }
        let page = i32::from(self.size.1) - 2 * STEP;
        match key.code {
            KeyCode::Esc => return self.escape(),
            KeyCode::PageUp => return self.scroll_by(-page.max(STEP)),
            KeyCode::PageDown => return self.scroll_by(page.max(STEP)),
            _ => {}
        }
        let before = self.hands.focus().copied();
        let did = self.hands.key(key);
        self.did(before, did, true);
    }

    fn typed(&mut self, text: &str) {
        if self.early.too_soon() || self.busy.is_some() {
            return;
        }
        if text == " " && !self.hands.in_field() {
            let before = self.hands.focus().copied();
            let did = self.hands.key(&KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE));
            return self.did(before, did, true);
        }
        for c in text.chars() {
            Typed::heard(&mut self.alt_gr, &KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        self.insert(text);
    }

    fn pasted(&mut self, text: &str) {
        if self.early.too_soon() || self.busy.is_some() {
            return;
        }
        match self.hands.focus() {
            Some(Tap::Name | Tap::Code) => {
                let line = text.split(['\t', '\r', '\n']).find(|line| !line.trim().is_empty());
                self.insert(line.unwrap_or_default().trim());
            }
            _ => self.insert(text.trim_end_matches(['\r', '\n'])),
        }
    }

    fn insert(&mut self, text: &str) {
        let Some(field) = self.field() else { return };
        if text.is_empty() {
            return;
        }
        let fits = field.insert(text);
        self.edited();
        if !fits {
            self.said = format!("That is too long: at most {MAX_SECRET_BYTES} bytes.");
        }
    }

    fn edited(&mut self) {
        self.said.clear();
        (self.follow, self.changed) = (Some(To::Lit), true);
    }

    fn pointer(&mut self, what: Pointer, x: i16, y: i16) {
        if let Pointer::Wheel(by) = what {
            self.scroll_by(-i32::from(by));
        }
        if what == Pointer::Pressed && self.early.click_too_soon() {
            return;
        }
        let before = self.hands.focus().copied();
        let did = self.hands.pointer(what, x, y);
        self.did(before, did, false);
    }

    fn scroll_by(&mut self, by: i32) {
        // (as far as the page goes: see `draw`)
        self.scroll = self.scroll.saturating_add(by);
        self.changed = true;
    }

    fn did(&mut self, before: Option<Tap>, did: Did<Tap>, by_key: bool) {
        match did {
            Did::Nothing => return,
            Did::Moved => {
                if by_key {
                    self.follow = Some(To::Lit);
                }
                if before == Some(Tap::Name) && self.hands.focus() != before.as_ref() {
                    self.settle_name();
                }
            }
            Did::Do(tap) => {
                self.entered = by_key && self.hands.in_field();
                self.act(tap);
            }
        }
        self.changed = true;
    }

    /// Show the name as friends will see it. What is wrong with it is said at the end. True: it is another than was typed.
    fn settle_name(&mut self) -> bool {
        let settled = self.host.as_ref().and_then(|host| host.name(self.name.text()).ok());
        let other = settled.filter(|name| name != self.name.text());
        other.iter().for_each(|name| self.name.set(name));
        other.is_some()
    }

    fn escape(&mut self) {
        let back = match self.page {
            _ if self.busy.is_some() => None,
            Page::Guard | Page::CodeBack | Page::Recover | Page::NoFolder | Page::Untie => Some(Tap::Back),
            _ => None,
        };
        back.into_iter().for_each(|tap| self.act(tap));
        self.changed = true;
    }

    fn act(&mut self, tap: Tap) {
        if self.busy.is_some() {
            return; // (one thing at a time)
        }
        match (self.page, tap) {
            (_, Tap::Name | Tap::Secret | Tap::Again | Tap::Code) => {}
            (Page::First, Tap::Guard) => self.go(Page::Guard),
            (Page::First, Tap::Start) => self.start(),
            (Page::First | Page::Unlock, Tap::HaveCode) => self.have_code(),
            (Page::Guard, Tap::Enable) => {
                let doing = if self.takes.permission { format!("{SYSTEM} asks for your permission now") } else { "Turning it on".into() };
                self.ask(&doing, |host, _| Told::Guarded(host.enable()));
            }
            (Page::Guard, Tap::Back) => self.go(Page::First),
            (Page::Code, Tap::Wrote) => self.go(Page::CodeBack),
            (Page::Code, Tap::Without) => {
                self.host.iter().for_each(|host| host.without_recovery());
                self.make();
            }
            (Page::CodeBack, Tap::Back) => self.go(Page::Code),
            (Page::CodeBack, Tap::Check) => {
                let written = self.host.as_ref().map_or(Ok(()), |host| host.written(self.code.text()));
                match written {
                    Ok(()) => self.make(),
                    Err(why) => self.wrong(Tap::Code, why),
                }
            }
            (Page::Making, Tap::Retry) => self.make(),
            (Page::Making, Tap::GoOn) => self.finish(End::Done),
            (Page::Unlock, Tap::Open) => self.open(),
            (Page::Recover, Tap::Open) => self.recover(),
            (Page::Recover | Page::NoFolder, Tap::Back) => self.go_back(),
            (Page::Untie, Tap::No | Tap::Back) => self.go_back(),
            (Page::Untie, Tap::Yes) => self.go(Page::Recover),
            (Page::Other, Tap::Open) => self.open(),
            (Page::Other, Tap::Skip) => {
                self.skipped = true;
                self.finish(End::Done);
            }
            (Page::Unlock | Page::Recover | Page::Other | Page::Look, Tap::LookFirst) => {
                if self.page != Page::Look {
                    self.then = self.page;
                }
                if let Some(looks) = self.looks.clone() {
                    self.have("Looking for spy tools", move |_| Told::Looked(looks()));
                }
            }
            (Page::Look, Tap::Unwatched) => self.go(self.then),
            (Page::Question, Tap::Yes) => self.finish(End::Done),
            (_, Tap::No | Tap::Close) => self.finish(End::Left),
            _ => {}
        }
    }

    /// From a recovery code to where you came from.
    fn go_back(&mut self) {
        let made = self.host.as_ref().is_some_and(|host| host.is_made());
        self.go(if made { Page::Unlock } else { Page::First });
    }

    /// Your name and passphrase are typed: look at them, then go on to the recovery code.
    fn start(&mut self) {
        let Some(host) = self.host.clone() else { return };
        // With Enter you go from field to field, and are told nothing about those you have not come to.
        let clicked = !self.entered;
        if let Err(why) = host.name(self.name.text()) {
            return self.wrong(Tap::Name, why);
        }
        let renamed = self.settle_name();
        if self.secret.is_empty() {
            return self.wrong(Tap::Secret, if clicked { "Choose a passphrase." } else { "" });
        }
        if let Some(weakness) = words::weakness(self.secret.text(), self.name.text()) {
            return self.wrong(Tap::Secret, weakness);
        }
        if self.again.is_empty() {
            return self.wrong(Tap::Again, if clicked { "Type the passphrase a second time." } else { "" });
        }
        if self.secret.text() != self.again.text() {
            self.secret.clear();
            self.again.clear();
            return self.wrong(Tap::Secret, "Those two were not the same. Choose it again.");
        }
        if renamed {
            self.wrong(Tap::Again, format!("Your friends will see the name {}.", self.name.text()));
            return self.quiet = true;
        }
        self.you = Some((self.name.text().to_owned(), self.passphrase().text));
        self.go(Page::Making);
        self.ask("Asking your keyring", |host, _| Told::Recovery(host.recovery()));
    }

    /// The passphrase that was typed. It is no longer in its field.
    fn passphrase(&mut self) -> Typed {
        let mut text = empty_secret();
        push_secret(&mut text, self.secret.text()); // (the field holds no more than fits)
        self.secret.clear();
        Typed { text, alt_gr: std::mem::replace(&mut self.alt_gr, empty_secret()) }
    }

    fn open(&mut self) {
        if self.secret.is_empty() {
            return self.wrong(Tap::Secret, "");
        }
        let typed = self.passphrase();
        match self.opens.clone() {
            Some(opens) => self.have("Opening", move |_| Told::Unlocked(opens(typed))),
            None => self.ask("Opening", move |host, _| Told::Unlocked(host.unlock(typed))),
        }
    }

    fn have_code(&mut self) {
        match self.recovers() {
            Ok(Recovers::Tied { untie }) => {
                self.untie = untie;
                self.go(if untie { Page::Untie } else { Page::Recover });
            }
            Ok(Recovers::Alone) => {
                self.go(Page::Unlock);
                (self.said, self.quiet) = ("This key needs no recovery code: your passphrase opens it.".into(), true);
            }
            Ok(Recovers::NoFolder(folder)) => {
                self.folder = folder;
                self.go(Page::NoFolder);
            }
            Err(why) => (self.said, self.quiet, self.follow) = (why, false, Some(To::Said)),
        }
    }

    fn recover(&mut self) {
        if self.code.text().trim().is_empty() {
            return self.wrong(Tap::Code, "");
        }
        if self.secret.is_empty() {
            return self.wrong(Tap::Secret, "");
        }
        let mut code = empty_secret();
        if !push_secret(&mut code, self.code.text()) {
            return self.wrong(Tap::Code, "That is no recovery code: it is too long.");
        }
        let (typed, untie) = (self.passphrase(), self.untie);
        self.ask("Opening", move |host, _| Told::Unlocked(host.recover(&code, typed, untie)));
    }

    // --- the pages -------------------------------------------------------------------

    /// The page for a window of this size, and from now on what can be used on it.
    fn draw(&mut self, size: (u16, u16)) -> Picture {
        self.size = size;
        let mut picture = Picture::default();
        // Laid out again if something else is lit, or it scrolls there. Neither goes on for ever, but nothing here may.
        for _ in 0..4 {
            let (w, h) = (i32::from(size.0), i32::from(size.1));
            let wide = ALONE.min(w - 2 * LEAST).max(1);
            let x = (w - wide) / 2;
            let high = self.lay(&mut Sheet::new(size, &self.hands), at(x, 0, wide, 0)).0;
            let over = (high + 2 * LEAST - h).max(0);
            self.scroll = self.scroll.clamp(0, over);
            let top = if over == 0 { (h - high) / 2 } else { LEAST - self.scroll };
            let mut sheet = Sheet::new(size, &self.hands);
            sheet.scrolls = over > 0;
            sheet.alone = Some(around(high));
            let (_, said) = self.lay(&mut sheet, at(x, top, wide, 0));
            let (drawn, laid) = sheet.done();
            picture = drawn;
            if self.hands.take(laid) {
                continue;
            }
            let place = match self.follow.take().filter(|_| over > 0) {
                Some(To::Said) => said,
                Some(To::Lit) => self.hands.to_see(),
                None => None,
            };
            let by = place.map_or(0, |place| {
                let (above, below) = (place.y - LEAST, place.bottom() + LEAST - h);
                if above < 0 {
                    above
                } else {
                    below.clamp(0, above)
                }
            });
            if by == 0 {
                break;
            }
            self.scroll += by;
        }
        picture
    }

    /// Lay the page out from `place` on. How high it is, and where it says what is wrong.
    fn lay(&self, sheet: &mut Sheet<Tap>, place: Place) -> (i32, Option<Place>) {
        let mut column = Column { sheet, x: place.x, y: place.y, w: place.w, said: None };
        match self.page {
            Page::First => self.first(&mut column),
            Page::Guard => self.guard(&mut column),
            Page::Restarts => {
                column.title("Chatty restarts");
                column.text("It comes back with Chatty Guard on.");
            }
            Page::Code => self.code(&mut column),
            Page::CodeBack => {
                column.title("Type the code from the paper");
                column.field("Recovery code", &self.code, Tap::Code);
                self.say(&mut column);
                (column.sheet.enter, column.sheet.first) = (Some(Tap::Check), Some(Tap::Code));
                column.buttons(vec![("Next", Button::Main, Tap::Check), ("Show it again", Button::Word, Tap::Back)]);
            }
            Page::Making => self.making(&mut column),
            Page::Unlock => self.unlock(&mut column),
            Page::Recover => {
                column.title("Open with a recovery code");
                self.unwatched(&mut column);
                column.field("Recovery code", &self.code, Tap::Code);
                column.field("Passphrase", &self.secret, Tap::Secret);
                self.say(&mut column);
                (column.sheet.enter, column.sheet.first) = (Some(Tap::Open), Some(Tap::Code));
                self.or_busy(&mut column, vec![("Open", Button::Main, Tap::Open), ("Back", Button::Word, Tap::Back)]);
            }
            Page::NoFolder => {
                column.title("Put your old Chatty folder back first");
                column.text("The code opens the key that is in it. Copy the folder from your backup to:");
                column.text(&self.folder);
                column.quiet("Then go back, and choose the recovery code again.");
                column.sheet.first = Some(Tap::Back);
                column.buttons(vec![("Back", Button::Soft, Tap::Back)]);
            }
            Page::Look => {
                column.title("Don't type your passphrase yet");
                column.text("Something that runs on this computer could read it:");
                self.say(&mut column);
                // (neither is lit: this is for you to choose)
                let look = ("Look again", Button::Soft, Tap::LookFirst);
                self.or_busy(&mut column, vec![look, ("Go on without", Button::Soft, Tap::Unwatched)]);
            }
            Page::Untie => {
                column.title("Use the passphrase alone?");
                column.text("This computer has no keyring, so your key can't be tied to it.");
                column.text("From then on your passphrase alone opens your key. It should be a strong one.");
                column.sheet.first = Some(Tap::No);
                column.buttons(vec![("Go back", Button::Soft, Tap::No), ("Go on", Button::Soft, Tap::Yes)]);
            }
            Page::Other => self.other(&mut column),
            Page::Question => {
                let Some(asked) = &self.asked else { return (0, None) };
                column.title(&asked.title);
                asked.text.iter().for_each(|text| column.text(text));
                column.sheet.first = Some(Tap::No);
                column.buttons(vec![(asked.no, Button::Soft, Tap::No), (asked.yes, Button::Soft, Tap::Yes)]);
            }
            Page::Trouble => {
                column.title("Chatty can't go on");
                self.troubles.iter().for_each(|text| column.text(text));
                column.sheet.first = Some(Tap::Close);
                column.buttons(vec![("Close", Button::Soft, Tap::Close)]);
            }
        }
        (column.y - BETWEEN - place.y, column.said)
    }

    fn first(&self, column: &mut Column) {
        column.title("Set up Chatty");
        let (state, more, button) = match &self.guard {
            Guard::Off => ("Chatty Guard is off", "Extra layers against malware".to_owned(), Some("Enable")),
            Guard::Partly(missing) => {
                let missing = format!("Missing: {}. {}", missing.join(", "), self.guard_said);
                ("Chatty Guard is partly on", missing.trim_end().to_owned(), Some("Try again"))
            }
            Guard::On(note) => ("Chatty Guard is on", note.clone().unwrap_or_default(), None),
        };
        column.row(state, &more, button.map(|name| (name, Tap::Guard)));
        column.field("Name your friends see", &self.name, Tap::Name);
        column.field("New passphrase", &self.secret, Tap::Secret);
        column.field("The same again", &self.again, Tap::Again);
        column.quiet("Nobody can reset your passphrase for you.");
        if self.installs {
            column.quiet(&format!("Start also adds Chatty to your {MENU_NAME}."));
        }
        self.say(column);
        (column.sheet.enter, column.sheet.first) = (Some(Tap::Start), Some(Tap::Name));
        column.buttons(vec![("Start", Button::Main, Tap::Start), ("I have a recovery code", Button::Word, Tap::HaveCode)]);
    }

    fn guard(&self, column: &mut Column) {
        column.title("Enable Chatty Guard");
        column.text("While Chatty is open, it looks for spy tools and at the devices connected to this computer. What it sees stays here.");
        if self.takes.permission {
            column.text("Its program moves to where only an administrator can change it, so malware can't swap it for a fake.");
        }
        if self.takes.kernel {
            column.text("Its kernel guard loads at every start: then no other program can open Chatty's memory.");
        }
        column.heading("What stops working");
        column.text("Next to a debugger or a memory tool, Chatty locks or closes.");
        if self.takes.kernel {
            column.text("Tools that profile every program at once no longer run.");
        }
        if self.takes.permission {
            let asks = format!("{SYSTEM} asks for your permission now, and again for each new version of Chatty. Then Chatty restarts.");
            column.quiet(&asks);
        }
        column.sheet.first = Some(Tap::Back);
        self.or_busy(column, vec![("Enable", Button::Main, Tap::Enable), ("Not now", Button::Word, Tap::Back)]);
    }

    fn code(&self, column: &mut Column) {
        column.title("Write down your recovery code");
        column.text("On a new computer, only this code and your passphrase together open your key.");
        column.groups(&self.shown);
        column.quiet("Keep the paper away from this computer. Chatty shows the code only now.");
        column.sheet.first = Some(Tap::Wrote);
        column.buttons(vec![("I wrote it down", Button::Main, Tap::Wrote), ("Go without one", Button::Word, Tap::Without)]);
    }

    fn making(&self, column: &mut Column) {
        column.title("Setting up Chatty");
        if self.busy.is_some() || self.troubles.is_empty() {
            return self.or_busy(column, vec![]);
        }
        self.troubles.iter().for_each(|text| column.text(text));
        column.sheet.first = Some(Tap::Retry);
        let other = if self.reachable { ("Go on", Button::Word, Tap::GoOn) } else { ("Close", Button::Word, Tap::Close) };
        column.buttons(vec![("Try again", Button::Main, Tap::Retry), other]);
    }

    fn unlock(&self, column: &mut Column) {
        column.title("Chatty is locked");
        let profile = self.profile.as_ref().map(|name| format!("Profile {name}."));
        // (the line about spy tools says it already)
        let guard = (self.guard == Guard::Off && self.looks.is_none()).then(|| "Chatty Guard is off.".to_owned());
        let quiet: Vec<String> = profile.into_iter().chain(guard).collect();
        if !quiet.is_empty() {
            column.y += NEAR - BETWEEN;
            column.quiet(&quiet.join(" "));
        }
        self.unwatched(column);
        column.field("Passphrase", &self.secret, Tap::Secret);
        self.say(column);
        (column.sheet.enter, column.sheet.first) = (Some(Tap::Open), Some(Tap::Secret));
        let mut buttons = vec![("Open", Button::Main, Tap::Open)];
        if self.code_helps {
            buttons.push(("I have a recovery code", Button::Word, Tap::HaveCode));
        }
        self.or_busy(column, buttons);
    }

    fn other(&self, column: &mut Column) {
        column.title(&format!("Open your profile {}", self.other));
        column.text("A new profile needs another name than your others, or friends could connect them. Those names are encrypted.");
        self.unwatched(column);
        column.field(&format!("Passphrase of {}", self.other), &self.secret, Tap::Secret);
        self.say(column);
        column.quiet("If you skip this, choose another name yourself. Bridges that you set up there are not used here then.");
        (column.sheet.enter, column.sheet.first) = (Some(Tap::Open), Some(Tap::Secret));
        self.or_busy(column, vec![("Open", Button::Main, Tap::Open), ("Skip", Button::Word, Tap::Skip)]);
    }

    /// Above each passphrase: that Chatty has not looked for spy tools, where a file keeps it from that.
    fn unwatched(&self, column: &mut Column) {
        if self.looks.is_some() {
            column.beside("Chatty hasn't looked for spy tools.", "Look first", Tap::LookFirst);
        }
    }

    fn say(&self, column: &mut Column) {
        if !self.said.is_empty() {
            let top = column.y;
            column.paragraph(BODY, if self.quiet { colors::QUIET } else { colors::DANGER_WORD }, &self.said);
            column.said = Some(at(column.x, top, column.w, column.y - BETWEEN - top));
        }
    }

    /// The buttons, or what Chatty is busy with.
    fn or_busy(&self, column: &mut Column, buttons: Vec<(&str, Button, Tap)>) {
        match &self.busy {
            Some(doing) => {
                let top = column.y;
                column.quiet(&format!("{doing}..."));
                column.y = column.y.max(top + BUTTON + BETWEEN); // (as high as the buttons, so that nothing jumps)
            }
            None if buttons.is_empty() => {}
            None => column.buttons(buttons),
        }
    }
}

/// A page, laid out from the top down.
struct Column<'s, 'h> {
    sheet: &'s mut Sheet<'h, Tap>,
    x: i32,
    y: i32,
    w: i32,
    /// Where it says what is wrong.
    said: Option<Place>,
}

impl Column<'_, '_> {
    fn title(&mut self, text: &str) {
        for line in crate::surface::text::wrap(text, HEAD.size, Weight::Bold, self.w.clamp(1, u16::MAX.into()) as u16) {
            self.sheet.text(at(self.x, self.y, self.w, HEAD.line), HEAD, Weight::Bold, colors::TEXT, &text[line]);
            self.y += HEAD.line;
        }
        self.y += BETWEEN;
    }

    fn heading(&mut self, text: &str) {
        self.sheet.text(at(self.x, self.y, self.w, BODY.line), BODY, Weight::Bold, colors::TEXT, text);
        self.y += BODY.line + NEAR;
    }

    fn paragraph(&mut self, kind: Type, color: crate::look::Rgb, text: &str) {
        self.y += self.sheet.paragraph(self.x, self.y, self.w, kind, color, text) + BETWEEN;
    }

    fn text(&mut self, text: &str) {
        self.paragraph(BODY, colors::TEXT, text);
    }

    fn quiet(&mut self, text: &str) {
        self.paragraph(BODY, colors::QUIET, text);
    }

    fn field(&mut self, name: &str, field: &Field, act: Tap) {
        self.y += self.sheet.field(self.x, self.y, self.w, name, field, act) + BETWEEN;
    }

    /// Something and how it is, with a button beside it.
    fn row(&mut self, state: &str, more: &str, button: Option<(&str, Tap)>) {
        let beside = button.map_or(0, |(name, _)| Sheet::<Tap>::button_width(name, Button::Soft) + SPACE);
        let room = (self.w - beside).max(1);
        self.sheet.text(at(self.x, self.y, room, BODY.line), BODY, Weight::Regular, colors::TEXT, state);
        let mut high = BODY.line;
        if !more.is_empty() {
            high += self.sheet.paragraph(self.x, self.y + high, room, SMALL, colors::QUIET, more);
        }
        if let Some((name, act)) = button {
            let top = self.y + (high.min(BODY.line + SMALL.line) - BUTTON) / 2;
            self.sheet.button(self.x + self.w - beside + SPACE, top, name, Button::Soft, act);
        }
        self.y += high.max(BUTTON) + APART;
    }

    /// A sentence, in as many lines as it takes, with a button beside it.
    fn beside(&mut self, text: &str, name: &str, act: Tap) {
        let button = Sheet::<Tap>::button_width(name, Button::Soft);
        let room = (self.w - button - SPACE).max(1);
        let high = self.sheet.paragraph(self.x, self.y, room, BODY, colors::TEXT, text);
        self.sheet.button(self.x + self.w - button, self.y + (high.min(2 * BODY.line) - BUTTON) / 2, name, Button::Soft, act);
        self.y += high.max(BUTTON) + BETWEEN;
    }

    /// A code, its groups in lines of four, or two, or one.
    fn groups(&mut self, code: &str) {
        let across = match self.w / GROUP {
            4.. => 4,
            2 | 3 => 2,
            _ => 1,
        };
        let groups: Vec<&str> = code.split('-').collect();
        for (n, group) in groups.iter().enumerate() {
            let (column, line) = (n as i32 % across, n as i32 / across);
            let place = at(self.x + column * GROUP, self.y + line * NUMBERS.line, GROUP, NUMBERS.line);
            self.sheet.text(place, NUMBERS, Weight::Regular, colors::TEXT, group);
        }
        self.y += (groups.len() as i32 + across - 1) / across * NUMBERS.line + BETWEEN;
    }

    fn buttons(&mut self, all: Vec<(&str, Button, Tap)>) {
        self.y += self.sheet.buttons(self.x, self.y, self.w, all) + BETWEEN;
    }
}

fn show(mut pages: Pages, window: &mut Window) -> io::Result<End> {
    run_in(&mut pages, window)
}

fn run_in(pages: &mut Pages, window: &mut Window) -> io::Result<End> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    runtime.block_on(run(pages, window))
}

async fn run(pages: &mut Pages, window: &mut Window) -> io::Result<End> {
    loop {
        if std::mem::take(&mut pages.wipes) {
            window.wipe()?; // (at the end too: whoever draws next waits until it is done)
        }
        if let Some(end) = pages.end {
            return Ok(end);
        }
        if pages.changed && window.ready() {
            pages.changed = false;
            let picture = pages.draw(window.size());
            window.show(picture)?;
        }
        let wake = window.deadline().into_iter().chain(window.next_try()).min();
        let told = async {
            match &mut pages.told {
                Some(told) => told.recv().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            what = window.next() => match what {
                Some(what) => pages.take(what),
                None => return Err(io::Error::other("Chatty's window is gone")),
            },
            news = told => pages.hear(news),
            () = tokio::time::sleep_until(wake.unwrap_or_else(Instant::now).into()), if wake.is_some() => {
                if window.deadline().is_some_and(|deadline| deadline <= Instant::now()) {
                    window.end();
                    return Err(io::Error::other("Chatty's window did not answer"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
