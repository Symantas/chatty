// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What keeps the chats from other eyes: a cover while you are in another
//! window, a lock that only your passphrase opens, and messages that go once
//! you have read them.
//!
//! A line counts as read when it was on the screen and you did something after
//! that. So what comes while you are away stays until you are back, however
//! often the window locks meanwhile. Behind the lock, what you have not read
//! yet and what you have half written is still in Chatty's memory, encrypted:
//! only your passphrase brings the key back (see `seal`).

use std::time::SystemTime;

use tokio::sync::oneshot;

use super::*;
use crate::cli::{empty_secret, push_secret, Typed as Passphrase, MAX_SECRET_BYTES};
use crate::keystore::Protection;
use crate::screen::{notice, Clear};
use crate::seal::SealError;

/// Says whether a passphrase is yours, or why not. Slow, as key files are.
pub type Check = Arc<dyn Fn(Passphrase) -> Result<(), String> + Send + Sync>;

/// How the window looks after itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Habits {
    /// Cover the chats while another window is in front.
    pub cover: bool,
    /// Lock then, at once.
    pub lock_away: bool,
    /// Lock after this long without a key or click (None: only when told to).
    pub lock_after: Option<Duration>,
    /// Forget a line this long after you read it (None: when you lock or leave).
    pub clear_after: Option<Duration>,
}

impl From<Protection> for Habits {
    /// From your signed store, and nothing else: a variable could come from any program of yours.
    fn from(chosen: Protection) -> Habits {
        Habits {
            cover: chosen.cover,
            lock_away: chosen.lock_away,
            lock_after: minutes(chosen.lock_after),
            clear_after: minutes(chosen.clear_after),
        }
    }
}

fn minutes(minutes: u32) -> Option<Duration> {
    (minutes > 0).then(|| Duration::from_secs(60 * u64::from(minutes)))
}

impl Habits {
    /// What your store has kept just now.
    pub fn take(&mut self, choice: Choice) {
        match choice {
            Choice::Away(away) => (self.cover, self.lock_away) = (away != Away::Stay, away == Away::Lock),
            Choice::LockAfter(after) => self.lock_after = minutes(after),
            Choice::ClearAfter(after) => self.clear_after = minutes(after),
        }
    }
}

impl ChatApp {
    /// Cover, lock and forget as `chosen` says. Until this is called: as by default.
    pub fn look_after_itself(&self, chosen: Protection) {
        self.state.lock().unwrap().habits = chosen.into();
    }
}

/// The page that asks for your passphrase, instead of the chats.
pub(super) struct Page {
    pub why: Vec<String>,
    pub secret: Zeroizing<String>,
    alt_gr: Zeroizing<String>,
    pub said: String,
    pub busy: bool,
}

/// More reasons to lock than this are not kept.
const REASONS: usize = 4;
/// A passphrase that is half typed is forgotten after this long.
const HALF_TYPED: Duration = Duration::from_secs(60);

impl Page {
    fn new(why: &str) -> Page {
        let mut page = Page { why: Vec::new(), secret: empty_secret(), alt_gr: empty_secret(), said: String::new(), busy: false };
        page.also(why);
        page
    }

    /// Another reason.
    fn also(&mut self, why: &str) {
        if !why.is_empty() && self.why.len() < REASONS && !self.why.iter().any(|known| known == why) {
            self.why.push(why.to_owned());
        }
    }

    fn forget_typed(&mut self) {
        (self.secret, self.alt_gr) = (empty_secret(), empty_secret());
    }
}

/// The same page, while Chatty is not locked: something you do needs your passphrase.
pub(super) struct Asks {
    pub page: Page,
    check: Check,
    answer: oneshot::Sender<bool>,
}

/// Which page a passphrase was typed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Which {
    Lock,
    Asks,
}

/// A passphrase to be checked.
pub(super) struct Trying {
    pub passphrase: Passphrase,
    pub check: Check,
    pub page: Which,
}

/// What came of [`ChatApp::lock_now`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The keys are wiped, and what was drawn is gone from memory and from the screen.
    Locked,
    /// The keys are wiped, and nothing drawn stays in memory, but the terminal takes no output just now: it still shows what
    /// was last drawn.
    Half,
    /// No window is there that could lock.
    Cannot,
}

/// What stands in front of the chats.
#[derive(Default)]
pub(super) struct Door {
    pub check: Option<Check>,
    pub lock: Option<Page>,
    pub asks: Option<Asks>,
    /// Another window is in front.
    pub away: bool,
    pub trying: Option<Trying>,
    /// It locked again while a passphrase was being checked: that one opens nothing.
    again: bool,
    /// When you last did something, by both clocks: the first stands still while the computer sleeps.
    active: Option<(Instant, SystemTime)>,
    /// The drawn window has to go from memory too.
    pub forget: bool,
    /// That was done since it locked.
    pub wiped: bool,
    /// What was typed so far was not for the page that came.
    pub drain: bool,
    /// Told as it locks and opens.
    pub told: Option<Arc<dyn Fn(bool) + Send + Sync>>,
    /// The same, for who waits for it.
    pub now: watch::Sender<bool>,
    /// Lines that came since it locked, and how many of them went again.
    pub came: u64,
    gone: u64,
}

impl Door {
    /// A line goes from its chat.
    pub fn let_go(&mut self, kept: &Kept) {
        self.gone += u64::from(kept.number().is_some());
    }

    fn tell(&self, locked: bool) {
        self.now.send_replace(locked);
        if let Some(told) = &self.told {
            told(locked);
        }
    }

    /// The page that is there, the lock's first.
    pub fn page(&mut self) -> Option<(&mut Page, Which)> {
        let asks = self.asks.as_mut().map(|asks| (&mut asks.page, Which::Asks));
        self.lock.as_mut().map(|page| (page, Which::Lock)).or(asks)
    }
}

/// Erases your keys from the disk, and returns what to say about it.
pub type Erase = Arc<dyn Fn() -> String + Send + Sync>;

/// What you type after Ctrl-X to erase your keys.
pub(super) const WORD: &str = "erase";
/// What it means.
pub(super) const GOES: &str =
    "Your identity, contacts, groups, settings and address go, for good. Files you received, the program and your other profiles stay.";
/// How long Chatty waits for it.
const PANIC_FOR: Duration = Duration::from_secs(10);
/// Nobody types the word faster than this. On Windows a paste comes key by key, all at once.
const TYPED_IN: Duration = Duration::from_millis(80);

/// The panic key: Ctrl-X, then the word "erase". One key alone could be hit by accident, or held
/// down by something on the keyboard; a paste never does it. It works at the lock too: whoever
/// sits there could delete the files anyway.
#[derive(Default)]
pub(super) struct Panic {
    pub erase: Option<Erase>,
    /// When Ctrl-X was pressed, and how much of the word came since.
    asked: Option<(Instant, usize)>,
    /// When the first letter came.
    began: Option<Instant>,
    meant: bool,
}

impl Panic {
    /// Whether the page that asks for the word is there.
    pub fn asks(&self, now: Instant) -> bool {
        self.asked.is_some_and(|(at, _)| now.saturating_duration_since(at) < PANIC_FOR)
    }

    pub fn ask(&mut self, now: Instant) {
        self.asked = Some((now, 0));
    }

    /// Whether this event was for it.
    pub fn takes(&mut self, event: &Event, now: Instant) -> bool {
        if self.erase.is_none() {
            return false;
        }
        let asks = self.asks(now);
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Release => return false,
            Event::Key(key) if key.code == KeyCode::Char('x') && key.modifiers == KeyModifiers::CONTROL => {
                self.ask(now);
                return true;
            }
            _ if !asks => {
                self.asked = None;
                return false;
            }
            Event::Key(key) => {
                let plain = !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
                let Some((_, typed)) = &mut self.asked else { return false };
                let next = WORD.chars().nth(*typed);
                if plain && key.kind == KeyEventKind::Press && matches!(key.code, KeyCode::Char(c) if Some(c.to_ascii_lowercase()) == next)
                {
                    if *typed == 0 {
                        self.began = Some(now);
                    }
                    *typed += 1;
                    if *typed == WORD.len() {
                        self.meant = self.began.is_some_and(|began| now.saturating_duration_since(began) >= TYPED_IN);
                        if !self.meant {
                            *typed = 0; // pasted: it still waits for you to type it
                        }
                    }
                } else {
                    self.asked = None;
                }
            }
            Event::Paste(_) => self.asked = None,
            Event::Mouse(mouse) if matches!(mouse.kind, MouseEventKind::Down(_)) => self.asked = None,
            Event::Mouse(_) => {}
            _ => return false, // you went to another window, say
        }
        true
    }

    /// What to do now, if you typed the whole word.
    pub fn take_meant(&mut self) -> Option<Erase> {
        std::mem::take(&mut self.meant).then(|| self.erase.clone())?
    }

    /// How much of the word is typed.
    pub fn typed(&self) -> &'static str {
        &WORD[..self.asked.map_or(0, |(_, typed)| typed)]
    }

    /// The page instead of the chats.
    pub fn draw(&self, buf: &mut Buffer) {
        let area = buf.area;
        let mut canvas = Canvas { buf };
        canvas.clear();
        let (x, mut y) = (if area.width >= 60 { 8 } else { 2 }, if area.height >= 22 { 5 } else { 1 });
        let room = (i32::from(area.width) - x - 2).clamp(1, 60) as usize;
        canvas.text(x, y, "Erase your keys from this computer?", bold(ALARM));
        y += 2;
        y = canvas.paragraph(x, y, room, GOES, ink(ASH)) + 1;
        y = canvas.paragraph(x, y, room, &format!("To do it now, type: {WORD}"), bold(BONE)) + 1;
        canvas.text(x, y, self.typed(), bold(ALARM));
        canvas.text(x, y + 2, "Any other key: nothing is erased.", ink(ASH));
    }
}

impl State {
    /// Whether the chats must not be seen now.
    pub(super) fn hidden(&self) -> bool {
        self.door.away || self.door.lock.is_some() || self.door.asks.is_some()
    }

    /// Lock the window, if it is not locked yet. False if nothing could open it again.
    pub(super) fn lock(&mut self, why: &str) -> bool {
        // The keys first: all that is kept is encrypted already.
        if self.door.check.is_none() || !self.seal.lock() {
            return false;
        }
        if let Some(page) = &mut self.door.lock {
            page.also(why);
            self.door.again |= page.busy;
            return true;
        }
        self.door.lock = Some(Page::new(why));
        (self.door.again, self.door.wiped, self.door.came, self.door.gone) = (false, false, 0, 0);
        // (a change that is being made already is answered once it is made)
        if self.door.asks.as_ref().is_some_and(|asks| !asks.page.busy) {
            self.end_asking(false);
        }
        if !self.answering {
            self.menu = None; // a question still wants its answer afterwards
        }
        self.scrolled = 0;
        self.drop_lines(|kept| kept.read.is_some());
        for input in self.drafts.values_mut().chain([&mut self.input]) {
            input.forget_history(|_| true);
        }
        // Shown, but maybe to an empty chair: it waits for you.
        self.lines.values_mut().flatten().for_each(|kept| kept.drawn = false);
        if let Some(own) = &mut self.own {
            own.close();
        }
        self.waiting.lock();
        self.wipe_window();
        crate::hardening::scrub_stack();
        self.door.tell(true);
        true
    }

    /// Lock, whatever you were just doing.
    pub(super) fn lock_now(&mut self, why: &str) -> bool {
        if !self.lock(why) {
            return false;
        }
        if let Some(page) = &mut self.door.lock {
            page.forget_typed();
        }
        self.door.drain = true;
        true
    }

    /// Everything goes, and nothing brings it back: see [`super::wipe_now`].
    pub(super) fn wipe(&mut self) {
        self.seal.wipe();
        if let Some(own) = &mut self.own {
            own.close();
        }
        self.wipe_window();
        self.motion = Motion { still: true, ..Motion::default() };
        [self.door.lock.as_mut(), self.door.asks.as_mut().map(|asks| &mut asks.page)].into_iter().flatten().for_each(Page::forget_typed);
        self.door.trying = None;
        crate::hardening::scrub_stack();
    }

    /// Open what is kept, with your identity. All of it goes under a new open key. What came while
    /// Chatty was locked has to be all there, in the order it came.
    pub(super) fn unseal(&mut self, identity: &Identity) -> Result<(), SealError> {
        if self.door.again {
            return Err(SealError::LockedAgain);
        }
        let locked = self.seal.is_locked();
        self.seal.open(identity)?;
        if locked {
            let mut wrong = self.settle_lines();
            let menu = self.menu.as_mut().and_then(|menu| if let Title::Asked(said) = &mut menu.title { Some(said) } else { None });
            if let Some(reader) = self.seal.reader() {
                [self.warning.as_mut(), self.asking.as_mut(), menu].into_iter().flatten().for_each(|said| said.settle(&reader));
                let ahead = self.ahead.as_mut().map(|(_, input)| input);
                self.drafts.values_mut().chain([&mut self.input]).chain(ahead).for_each(|input| input.settle(&reader));
                self.waiting.settle(&reader);
            }
            self.seal.settle();
            self.join_ahead();
            self.give_back();
            let (came, gone) = (std::mem::take(&mut self.door.came), std::mem::take(&mut self.door.gone));
            wrong |= came != gone;
            if wrong {
                self.show(notice(
                    "WARNING: what came while Chatty was locked is not as it was: lines are missing, or were changed in \
                     Chatty's memory. Ask your friends what they wrote",
                ));
            }
        }
        Ok(())
    }

    /// Whether any line that came was changed or moved. Each that is right counts as gone from those that came.
    fn settle_lines(&mut self) -> bool {
        let Some(reader) = self.seal.reader() else { return true };
        let mut wrong = false;
        for (chat, lines) in &mut self.lines {
            let place = kept::place(chat.as_deref());
            let mut last = None;
            for kept in lines {
                let (number, right) = (kept.number(), kept.settle(&reader, &place));
                // (an older one that was changed says so itself)
                let Some(number) = number else { continue };
                wrong |= last.is_some_and(|last| number <= last) || !right;
                last = Some(number);
                self.door.gone += 1;
            }
        }
        wrong
    }

    /// Put the page in front of the chats that asks for your passphrase, without locking them.
    pub(super) fn ask_for(&mut self, why: String, check: Check) -> oneshot::Receiver<bool> {
        let (answer, answered) = oneshot::channel();
        if self.door.lock.is_none() {
            // (an earlier one, if there could be any, is dropped, which says no)
            self.door.asks = Some(Asks { page: Page::new(&why), check, answer });
        }
        answered
    }

    fn end_asking(&mut self, done: bool) {
        if let Some(asks) = self.door.asks.take() {
            let _ = asks.answer.send(done);
        }
    }

    /// What came of the passphrase you typed.
    pub(super) fn tried(&mut self, which: Which, result: Result<(), String>) {
        if which == Which::Asks {
            match (result, &mut self.door.asks) {
                (Err(why), Some(asks)) if self.door.lock.is_none() => (asks.page.busy, asks.page.said) = (false, why),
                (result, _) => self.end_asking(result.is_ok()),
            }
            return;
        }
        let again = std::mem::take(&mut self.door.again);
        let sealed = self.seal.is_locked();
        let Some(page) = &mut self.door.lock else { return };
        let result = match result {
            Ok(()) if again => Err(SealError::LockedAgain.to_string()),
            Ok(()) if sealed => Err(SealError::Changed.to_string()),
            result => result,
        };
        match result {
            Ok(()) => {
                self.door.lock = None;
                self.stay();
                if self.question {
                    self.asked = Question::asked(); // what you typed was not for it
                }
                self.door.tell(false);
            }
            Err(why) => {
                (page.busy, page.said) = (false, why);
                self.seal.lock(); // it was opened, but not for you
            }
        }
    }

    /// You are here, and did something.
    fn stay(&mut self) {
        self.door.active = Some((Instant::now(), SystemTime::now()));
    }

    /// What was on the screen until now, you have read.
    fn read(&mut self) {
        let key = self.open_key();
        for kept in self.lines.get_mut(&key).into_iter().flatten().filter(|kept| kept.drawn && kept.read.is_none()) {
            kept.read = Some(Instant::now());
        }
    }

    /// Whether the window in front of the chats, or the way back to them, took this event.
    pub(super) fn at_the_door(&mut self, event: &Event, typed: &Typing) -> bool {
        match event {
            Event::FocusLost => {
                if self.habits.lock_away && self.door.lock.is_none() {
                    self.lock("");
                }
                if self.habits.cover && !self.door.away {
                    self.door.away = true;
                    let place = self.own.as_ref().and_then(|own| own.hands.place());
                    self.wipe_window();
                    if let Some(own) = &mut self.own {
                        own.before = place;
                    }
                }
                return true;
            }
            Event::FocusGained => {
                self.uncover();
                return true;
            }
            Event::Resize(..) => return true,
            // The mouse passes over windows that are not in front, too.
            Event::Mouse(mouse) if self.door.away && !matches!(mouse.kind, MouseEventKind::Down(_)) => return true,
            Event::Key(key) if key.kind == KeyEventKind::Release => return true,
            _ => {}
        }
        // Some terminals do not say that you are back, but only you can type.
        let was_away = self.uncover();
        if self.door.page().is_some() {
            self.stay();
            self.type_passphrase(event, typed);
            return true;
        }
        if !was_away {
            self.read();
        }
        self.stay();
        was_away && matches!(event, Event::Mouse(_)) // a click on what could not be seen
    }

    /// You are back: whether the chats were covered. The keyboard is where it was.
    fn uncover(&mut self) -> bool {
        if let Some(own) = &mut self.own {
            let before = own.before.take();
            own.hands.come_back(before);
        }
        std::mem::take(&mut self.door.away)
    }

    /// What AltGr types in your passphrase, as [`Passphrase`] needs to know it.
    pub(super) fn hear(&mut self, events: &[Event]) {
        if let Some((lock, _)) = self.door.page().filter(|(page, _)| !page.busy) {
            events.iter().filter_map(Event::as_key_event).for_each(|key| Passphrase::heard(&mut lock.alt_gr, &key));
        }
    }

    fn type_passphrase(&mut self, event: &Event, typed: &Typing) {
        if let Event::Key(key) = event {
            if leaves(key) {
                self.end_asking(false);
                self.leave(typed);
                return;
            }
        }
        let checks = (self.door.check.clone(), self.door.asks.as_ref().map(|asks| asks.check.clone()));
        let Some((lock, which)) = self.door.page().filter(|(page, _)| !page.busy) else { return };
        let mut fits = true;
        match event {
            Event::Paste(text) => fits = push_secret(&mut lock.secret, text.trim_end_matches(['\r', '\n'])),
            Event::Mouse(mouse) if mouse.kind == MouseEventKind::Down(MouseButton::Right) => return self.paste(),
            Event::Key(key) => match key.code {
                KeyCode::Esc if which == Which::Asks => return self.end_asking(false),
                KeyCode::Enter if lock.secret.is_empty() => return,
                KeyCode::Enter => {
                    let text = std::mem::replace(&mut lock.secret, empty_secret());
                    let alt_gr = std::mem::replace(&mut lock.alt_gr, empty_secret());
                    let Some(check) = (if which == Which::Lock { checks.0 } else { checks.1 }) else { return };
                    (lock.busy, lock.said) = (true, String::new());
                    self.door.trying = Some(Trying { passphrase: Passphrase { text, alt_gr }, check, page: which });
                    return;
                }
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => lock.secret.clear(),
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    fits = push_secret(&mut lock.secret, c.encode_utf8(&mut [0; 4]));
                }
                KeyCode::Backspace => drop(lock.secret.pop()),
                _ => return,
            },
            _ => return,
        }
        lock.said = if fits { String::new() } else { format!("That is too long: at most {MAX_SECRET_BYTES} bytes.") };
    }

    /// What time does: lines you have read go, and the window locks when nobody is there.
    pub(super) fn tidy(&mut self, now: Instant, clock: SystemTime) {
        if let Some(after) = self.habits.clear_after {
            let old = |at: Instant| now.saturating_duration_since(at) >= after;
            // (its own window gets a picture without them, and you go on with what you do there)
            if self.drop_lines(|kept| kept.read.is_some_and(old)) && self.own.is_none() {
                self.wipe_window();
            }
            for input in self.drafts.values_mut().chain([&mut self.input]) {
                input.forget_history(old);
            }
        }
        let (active, active_clock) = *self.door.active.get_or_insert((now, clock));
        let idle = now.saturating_duration_since(active).max(clock.duration_since(active_clock).unwrap_or_default());
        if let Some((page, _)) = self.door.page().filter(|_| idle >= HALF_TYPED) {
            page.forget_typed();
        }
        if let Some(own) = self.own.as_mut().filter(|_| idle >= HALF_TYPED) {
            own.forget_secrets();
        }
        if self.door.lock.is_none() && self.habits.lock_after.is_some_and(|after| idle >= after) {
            self.lock("");
        }
    }

    /// Forget one chat, or all of them, at once.
    pub(super) fn clear(&mut self, what: Clear) {
        match what {
            Clear::Chat(key) => {
                self.lines.remove(&key).iter().flatten().for_each(|kept| self.door.let_go(kept));
                self.unread.retain(|(chat, _)| Some(chat) != key.as_ref());
                if key.is_none() {
                    self.warning = None;
                }
                self.drafts.remove(&key);
                self.ahead.take_if(|(chat, _)| *chat == key);
                if key == self.input_of && !self.answering {
                    self.input = Input::default();
                }
            }
            Clear::All => {
                self.lines.values().flatten().for_each(|kept| self.door.let_go(kept));
                self.lines.clear();
                self.unread.clear();
                self.drafts.clear();
                self.ahead = None;
                self.input = Input::default();
                self.warning = None;
            }
        }
        self.scrolled = 0;
        (self.motion.below, self.motion.arrived) = (None, None);
        self.wipe_window();
    }

    /// Drop the lines that `goes` says, except what stays; whether any went.
    fn drop_lines(&mut self, goes: impl Fn(&Kept) -> bool) -> bool {
        let mut gone = false;
        for (chat, lines) in &mut self.lines {
            let before = lines.len();
            lines.retain(|kept| {
                let stays = !(kept.passes(chat.is_none()) && goes(kept));
                if !stays {
                    self.door.let_go(kept);
                }
                stays
            });
            gone |= lines.len() < before;
        }
        if gone {
            (self.motion.below, self.motion.arrived) = (None, None);
            self.scroll(0); // there may be less to read back
        }
        gone
    }

    /// Everything that was drawn goes from memory, not only from the screen.
    pub(super) fn wipe_window(&mut self) {
        (self.shown, self.before, self.over) = (None, None, None);
        (self.motion.page, self.motion.menu) = (None, None);
        self.spots.clear();
        self.hint.clear();
        if let Some(own) = &mut self.own {
            own.hands.forget();
        }
        self.door.forget = true;
    }

    /// Messages that wait for you.
    pub(super) fn waiting(&self) -> usize {
        self.lines.values().flatten().filter(|kept| kept.incoming && !kept.drawn && kept.read.is_none()).count()
    }

    /// The window while the chats must not be seen: no name, no word of them.
    pub(super) fn draw_door(&self, buf: &mut Buffer) {
        let area = buf.area;
        let mut canvas = Canvas { buf };
        canvas.clear();
        let (x, mut y) = (if area.width >= 60 { 8 } else { 2 }, if area.height >= 22 { 5 } else { 1 });
        let room = (i32::from(area.width) - x - 2).clamp(1, 60) as usize;
        let waiting = match self.waiting() {
            0 => String::new(),
            1 => "1 new message".into(),
            n => format!("{n} new messages"),
        };
        let asks = self.door.asks.as_ref().map(|asks| &asks.page);
        let covered = self.door.lock.is_none() && self.door.away;
        let Some(lock) = self.door.lock.as_ref().or(asks).filter(|_| !covered) else {
            canvas.text(x, y, "Chatty is covered", bold(BONE));
            y = canvas.paragraph(x, y + 2, room, "Come back to this window to see your chats.", ink(ASH));
            canvas.text(x, y + 1, &waiting, bold(VIOLET));
            return;
        };
        let locked = self.door.lock.is_some();
        canvas.text(x, y, if locked { "Chatty is locked" } else { "Your passphrase is needed" }, bold(BONE));
        y += 2;
        for why in &lock.why {
            y = canvas.paragraph(x, y, room, &crate::screen::displayable(why), ink(if locked { ALARM } else { BONE }));
        }
        y += i32::from(!lock.why.is_empty());
        let says = match locked {
            true if self.connection == super::CONNECTED => "Your passphrase opens your chats. Friends can still reach you.",
            true => "Your passphrase opens your chats.",
            false => "Nothing is changed without it.",
        };
        y = canvas.paragraph(x, y, room, says, ink(ASH));
        if !waiting.is_empty() {
            canvas.text(x, y + 1, &waiting, bold(VIOLET));
        }
        y += 4;
        let width = (room as i32).min(46);
        canvas.field(x, y, width);
        let field = |c| ink(c).bg(color(FIELD));
        let inside = (width - 4).max(1) as usize;
        canvas.text(x + 2, y, &" ".repeat(inside), field(BONE));
        let dots = lock.secret.chars().count().min(inside - 1);
        let after = canvas.text(x + 2, y, &"●".repeat(dots), field(BONE));
        if !lock.busy {
            canvas.text(after, y, " ", ink(INK).bg(color(LIME)));
        }
        y += 3;
        y = if lock.busy {
            canvas.paragraph(x, y, room, if locked { "Unlocking" } else { "Checking" }, ink(LIME))
        } else if !lock.said.is_empty() {
            canvas.paragraph(x, y, room, &crate::screen::displayable(&lock.said), ink(ALARM))
        } else {
            y
        };
        canvas.text(x, y + 1, if locked { "Enter open   Ctrl-Q quit" } else { "Enter confirm   Esc cancel   Ctrl-Q quit" }, ink(ASH));
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{app, ctrl, incoming, key, screen_text, Chats};
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    fn me() -> &'static Identity {
        static ME: std::sync::OnceLock<Identity> = std::sync::OnceLock::new();
        ME.get_or_init(Identity::generate)
    }

    /// The app with bob's chat open, and a passphrase, "right".
    fn at_bobs() -> (ChatApp, Arc<Chats>, mpsc::UnboundedReceiver<Typed>, Typing) {
        let (app, chats) = app();
        app.open_with(Arc::new(|typed| if *typed.text == *"right" { Ok(()) } else { Err("wrong passphrase".into()) }));
        app.unseal(me()).unwrap();
        app.state.lock().unwrap().habits = Protection::default().into();
        chats.open(Some(Conversation::Direct("bob".into())));
        let (typed, received) = mpsc::unbounded_channel();
        (app, chats, received, typed)
    }

    fn type_text(state: &mut State, text: &str, typed: &Typing) {
        text.chars().for_each(|c| handle(state, key(KeyCode::Char(c)), typed));
    }

    /// As fingers do it.
    fn type_by_hand(state: &mut State, text: &str, typed: &Typing) {
        for c in text.chars() {
            handle(state, key(KeyCode::Char(c)), typed);
            std::thread::sleep(TYPED_IN / 3);
        }
    }

    /// Enter on the lock's page, and the answer.
    fn enter(state: &mut State, typed: &Typing) {
        handle(state, key(KeyCode::Enter), typed);
        if let Some(Trying { passphrase, check, page }) = state.door.trying.take() {
            let mut result = check(passphrase);
            if result.is_ok() && page == Which::Lock {
                result = state.unseal(me()).map_err(|e| e.to_string()); // (as `opens_for` has it)
            }
            state.tried(page, result);
        }
    }

    fn has(state: &State, text: &str) -> bool {
        state.lines.keys().any(|chat| state.open_lines(chat.as_deref()).iter().any(|line| line.text().contains(text)))
    }

    #[test]
    fn only_the_panic_key_and_then_the_whole_word_erases() {
        let (app, _chats, mut received, typed) = at_bobs();
        let mut state = app.state.lock().unwrap();
        // Without anything to erase with, there is no such key.
        handle(&mut state, ctrl('x'), &typed);
        type_text(&mut state, "erase", &typed);
        assert!(state.panic.take_meant().is_none() && state.typed() == "erase");
        state.typing("");
        state.panic.erase = Some(Arc::new(|| "erased".into()));
        // Nearly: the wrong word, the key held down, another key on the way, a paste, a release.
        type_text(&mut state, "erase", &typed);
        assert_eq!(state.typed(), "erase", "in a message it is a word like others");
        state.typing("");
        let quick = |state: &mut State, events: Vec<Event>| events.into_iter().for_each(|event| handle(state, event, &typed));
        let word = |text: &str| text.chars().map(|c| key(KeyCode::Char(c))).collect::<Vec<_>>();
        for near in [
            vec![ctrl('x'); 40],
            [vec![ctrl('x')], word("eraze"), word("erase")].concat(),
            [vec![ctrl('x')], word("era"), vec![key(KeyCode::Enter)], word("se")].concat(),
            [vec![ctrl('x')], word("era"), vec![ctrl('x')], word("se")].concat(),
            vec![ctrl('x'), Event::Paste("erase".into())],
            [vec![ctrl('x')], crate::window::gather(word("erase"))].concat(), // a paste, on Windows
            [vec![ctrl('x')], word("erase"), word("erase")].concat(),
            [vec![ctrl('x')], vec![ctrl('e'); 5]].concat(),
        ] {
            quick(&mut state, near);
            assert!(state.panic.take_meant().is_none());
            handle(&mut state, key(KeyCode::Esc), &typed);
            state.typing("");
        }
        // Too late.
        let start = Instant::now();
        assert!(state.panic.takes(&ctrl('x'), start) && state.panic.asks(start + PANIC_FOR / 2));
        assert!(!state.panic.takes(&key(KeyCode::Char('e')), start + PANIC_FOR));
        // Meant, in the chat; nothing of it is sent.
        handle(&mut state, ctrl('x'), &typed);
        assert!(screen_text(&mut state).contains("type: erase"));
        type_by_hand(&mut state, "Erase", &typed);
        assert_eq!(state.panic.take_meant().unwrap()(), "erased");
        assert!(state.panic.take_meant().is_none(), "once");
        // And with the window locked, without the passphrase.
        handle(&mut state, key(KeyCode::Esc), &typed);
        assert!(state.lock(""));
        handle(&mut state, ctrl('x'), &typed);
        type_text(&mut state, "erase", &typed);
        assert!(state.panic.take_meant().is_none(), "pasted");
        type_by_hand(&mut state, "erase", &typed);
        assert!(state.panic.take_meant().is_some(), "typed after all, in the same ten seconds");
        while let Ok(sent) = received.try_recv() {
            assert!(!matches!(sent, Typed::Line(_)));
        }
    }

    #[test]
    fn a_draft_stays_with_its_chat() {
        let (app, chats, mut received, typed) = at_bobs();
        let mut state = app.state.lock().unwrap();
        type_text(&mut state, "only for bob", &typed);
        handle(&mut state, key(KeyCode::Left), &typed);
        handle(&mut state, ctrl('n'), &typed);
        assert_eq!((state.current().unwrap().name(), state.typed().as_str()), ("carol", ""));
        type_text(&mut state, "hi carol", &typed);
        handle(&mut state, key(KeyCode::Enter), &typed);
        handle(&mut state, ctrl('p'), &typed);
        assert_eq!((state.typed().as_str(), state.input.cursor), ("only for bob", 11));
        // what was sent to carol does not come up for bob
        handle(&mut state, key(KeyCode::Up), &typed);
        assert_eq!(state.typed(), "only for bob");
        // and the same when the chat changes in another way, as by /to
        state.opened = None;
        chats.open(Some(Conversation::Direct("carol".into())));
        handle(&mut state, key(KeyCode::Up), &typed);
        while let Ok(sent) = received.try_recv() {
            assert!(!matches!(sent, Typed::Line(line) if line != "hi carol"));
        }
        state.opened = None;
        chats.open(Some(Conversation::Direct("bob".into())));
        assert!(screen_text(&mut state).contains("only for bob"));
    }

    #[test]
    fn a_draft_waits_for_its_chat_while_a_question_is_asked() {
        let (app, _, _received, typed) = at_bobs();
        let mut state = app.state.lock().unwrap();
        type_text(&mut state, "only for bob", &typed);
        state.wait_for(YES_OR_NO.into());
        state.asked.later();
        handle(&mut state, ctrl('n'), &typed); // to carol, before answering
        type_text(&mut state, "n", &typed);
        state.wait_for("to carol> ".into());
        assert_eq!(state.typed(), "n", "typed here, and no more than that");
        handle(&mut state, ctrl('p'), &typed);
        assert_eq!(state.typed(), "only for bob");
    }

    #[test]
    fn nothing_is_kept_of_someone_you_removed() {
        let (app, chats) = app();
        let (typed, _received) = mpsc::unbounded_channel();
        app.show(incoming("bob", "from bob"));
        app.show(incoming("dave", "from dave"));
        let mut state = app.state.lock().unwrap();
        state.input_of = Some("dave".into()); // as if his chat was open until now
        state.typing("for dave");
        handle(&mut state, ctrl('n'), &typed);
        assert!(state.drafts.contains_key(&Some("dave".into())));
        // Your list can't be read just now: nobody is gone for that.
        state.chats = Some(Arc::new(Chats { current: Mutex::new(None), list: vec![], online: None, keys: HashMap::new() }));
        state.refresh();
        assert!(has(&state, "from dave"));
        state.chats = Some(chats);
        state.refresh();
        assert!(has(&state, "from bob") && !has(&state, "from dave"));
        assert!(!state.drafts.contains_key(&Some("dave".into())) && !state.unread.iter().any(|(chat, _)| chat == "dave"));
    }

    #[test]
    fn leaving_the_window_covers_it_and_coming_back_shows_it() {
        let (app, _, _received, typed) = at_bobs();
        app.show(incoming("bob", "a secret"));
        {
            let mut state = app.state.lock().unwrap();
            assert!(screen_text(&mut state).contains("a secret"));
            handle(&mut state, Event::FocusLost, &typed);
            assert!(state.shown.is_none() && state.door.forget);
        }
        app.show(incoming("bob", "another"));
        let mut state = app.state.lock().unwrap();
        let screen = screen_text(&mut state);
        assert!(screen.contains("Chatty is covered") && screen.contains("1 new message"), "{screen}");
        assert!(!["bob", "carol", "friends", "alice", "secret", "another"].iter().any(|word| screen.contains(word)), "{screen}");
        // the mouse passing over it is not you coming back
        let mouse = |kind| Event::Mouse(MouseEvent { kind, column: 3, row: 3, modifiers: KeyModifiers::NONE });
        handle(&mut state, mouse(MouseEventKind::Moved), &typed);
        assert!(state.hidden());
        handle(&mut state, Event::FocusGained, &typed);
        assert!(screen_text(&mut state).contains("another"));
        // a terminal that only says when you leave: a key or click will do, and the click does nothing else
        handle(&mut state, Event::FocusLost, &typed);
        handle(&mut state, mouse(MouseEventKind::Down(MouseButton::Left)), &typed);
        assert!(!state.hidden() && state.current().unwrap().name() == "bob");
        handle(&mut state, Event::FocusLost, &typed);
        type_text(&mut state, "x", &typed);
        assert!(!state.hidden() && state.typed() == "x");
        state.habits.cover = false;
        handle(&mut state, Event::FocusLost, &typed);
        assert!(!state.hidden());
    }

    #[test]
    fn a_lock_forgets_what_you_read_and_opens_with_your_passphrase() {
        let (app, _, mut received, typed) = at_bobs();
        app.show(incoming("bob", "read this"));
        app.show(incoming("carol", "not read"));
        {
            let mut state = app.state.lock().unwrap();
            screen_text(&mut state);
            type_text(&mut state, "sent before", &typed);
            handle(&mut state, key(KeyCode::Enter), &typed);
            assert_eq!(received.try_recv().unwrap(), Typed::Line("sent before".into()));
            type_text(&mut state, "half a li", &typed);
            handle(&mut state, ctrl('l'), &typed);
            assert!(state.lines[&Some("bob".into())].is_empty() && state.lines[&Some("carol".into())].len() == 1);
            assert!(!has(&state, "not read") && state.typed().is_empty(), "nothing can be read now");
            assert!(!state.input.has_history() && state.shown.is_none());
            assert!(state.lock("a spy tool runs"), "locked already");
        }
        app.show(incoming("bob", "while you were away"));
        let mut state = app.state.lock().unwrap();
        let screen = screen_text(&mut state);
        assert!(screen.contains("Chatty is locked") && screen.contains("a spy tool runs") && screen.contains("2 new messages"), "{screen}");
        assert!(!["bob", "carol", "friends", "alice", "read", "away"].iter().any(|word| screen.contains(word)), "{screen}");
        // Nothing but the passphrase opens it, and what is typed goes nowhere else.
        for event in [key(KeyCode::Enter), key(KeyCode::Esc), key(KeyCode::F(1)), ctrl('n'), Event::FocusLost, Event::FocusGained] {
            handle(&mut state, event, &typed);
            assert!(state.door.lock.is_some() && state.menu.is_none());
        }
        type_text(&mut state, "wrong", &typed);
        assert!(!screen_text(&mut state).contains("wrong"));
        enter(&mut state, &typed);
        assert!(screen_text(&mut state).contains("wrong passphrase"));
        handle(&mut state, Event::Paste("right\n".into()), &typed);
        enter(&mut state, &typed);
        assert!(received.try_recv().is_err());
        let screen = screen_text(&mut state);
        assert!(screen.contains("while you were away") && screen.contains("half a li") && screen.contains("carol 1 new"), "{screen}");
        assert!(!screen.contains("read this"));
        // You may always leave.
        state.lock("");
        handle(&mut state, ctrl('q'), &typed);
        assert_eq!(received.try_recv().unwrap(), Typed::Leave);
    }

    #[test]
    fn a_question_still_waits_after_the_lock_and_the_passphrase_does_not_answer_it() {
        let (app, _, mut received, typed) = at_bobs();
        app.asking("Remove bob?");
        let mut state = app.state.lock().unwrap();
        state.wait_for(YES_OR_NO.into());
        state.asked.later();
        state.lock("");
        assert!(!screen_text(&mut state).contains("bob"));
        type_text(&mut state, "right", &typed);
        enter(&mut state, &typed);
        handle(&mut state, key(KeyCode::Enter), &typed);
        assert!(state.menu.is_some() && received.try_recv().is_err());
        state.asked.later();
        handle(&mut state, key(KeyCode::Enter), &typed);
        assert_eq!(received.try_recv().unwrap(), Typed::Line("no".into()));
    }

    /// How often each of these texts is in this process's memory, as bytes or with other bytes between its letters.
    /// They are given turned around, so that looking for them leaves no other copy.
    #[cfg(target_os = "linux")]
    fn in_memory(turned: &[&[u8]]) -> Vec<usize> {
        use std::os::unix::fs::FileExt;
        let memory = std::fs::File::open("/proc/self/mem").unwrap();
        let mut found = vec![0; turned.len()];
        let mut buffer = vec![0u8; 1 << 20];
        let own = buffer.as_ptr() as u64..buffer.as_ptr() as u64 + buffer.len() as u64;
        let steps = [1, 4, std::mem::size_of::<ratatui::buffer::Cell>()];
        let most = 32 * steps[2];
        for map in std::fs::read_to_string("/proc/self/maps").unwrap().lines() {
            let (range, rest) = map.split_once(' ').unwrap();
            let (start, end) = range.split_once('-').unwrap();
            let (mut at, end) = (u64::from_str_radix(start, 16).unwrap(), u64::from_str_radix(end, 16).unwrap());
            while rest.starts_with("rw") && at < end {
                let read = memory.read_at(&mut buffer[..((end - at) as usize).min(1 << 20)], at).unwrap_or(0);
                for i in 0..read {
                    for (text, found) in turned.iter().zip(&mut found) {
                        if buffer[i] == !text[0] && !own.contains(&(at + i as u64)) {
                            let is = |step: &usize| (1..text.len()).all(|n| buffer[..read].get(i + n * step) == Some(&!text[n]));
                            *found += usize::from(steps.iter().any(is));
                        }
                    }
                }
                at += if read > most && at + (read as u64) < end { read - most } else { read.max(4096) } as u64;
            }
        }
        buffer.fill(0);
        found
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_locked_window_holds_no_word_of_the_chats() {
        let (app, _, received, typed) = at_bobs();
        // Made up as it runs, and kept only turned around.
        let new = || -> Vec<u8> { crate::crypto::random_bytes::<20>().iter().map(|byte| !(b'a' + byte % 26)).collect() };
        let plain = |turned: &[u8]| turned.iter().map(|byte| char::from(!byte)).collect::<String>();
        let words: Vec<Vec<u8>> = (0..8).map(|_| new()).collect();
        let turned: Vec<&[u8]> = words.iter().map(Vec::as_slice).collect();
        let [read, unread, draft, other, sent, warned, asked, came] = turned[..] else { unreachable!() };
        app.show(incoming("bob", &plain(read)));
        app.show(incoming("carol", &plain(unread)));
        app.show(notice(&format!("WARNING: {}", plain(warned))));
        let mut state = app.state.lock().unwrap();
        screen_text(&mut state);
        type_text(&mut state, &plain(sent), &typed);
        handle(&mut state, key(KeyCode::Enter), &typed);
        drop(received);
        type_text(&mut state, &plain(draft), &typed);
        let mut draft_for_carol = Input::default();
        draft_for_carol.set(&state.seal, &plain(other));
        state.drafts.insert(Some("carol".into()), draft_for_carol);
        state.asking = Some(Said::new(&state.seal, &plain(asked)));
        state.shown = Some({
            let mut buf = Buffer::empty(Rect::new(0, 0, 90, 16));
            render(&mut buf, &mut state);
            buf
        });
        let before = in_memory(&[read, draft, unread]);
        assert!(before[0] > 0 && before[1] > 0, "what is drawn is there: {before:?}");
        assert_eq!(before[2], 0, "what is not drawn is not");
        assert!(state.lock(""));
        drop(state);
        app.show(incoming("bob", &plain(came)));
        app.show(notice(&format!("WARNING: {}", plain(came))));
        crate::hardening::scrub_stack();
        assert_eq!(in_memory(&turned), [0; 8]);
        // And all of it comes back, but what was read.
        let mut state = app.state.lock().unwrap();
        handle(&mut state, Event::Paste("right".into()), &typed);
        enter(&mut state, &typed);
        assert!(!has(&state, &plain(read)) && [unread, came, warned].iter().all(|text| has(&state, &plain(text))));
        assert!(!has(&state, "is not as it was") && state.typed() == plain(draft));
        assert_eq!(state.drafts[&Some("carol".into())].value(&state.seal), plain(other));
        assert_eq!(state.asking.as_ref().unwrap().text(&state.seal), plain(asked));
        assert!(state.warning.as_ref().unwrap().text(&state.seal).contains(&plain(came)));
    }

    #[test]
    fn a_wipe_takes_the_keys_for_good() {
        let (app, _, _received, typed) = at_bobs();
        app.show(incoming("bob", "read this"));
        let mut state = app.state.lock().unwrap();
        type_text(&mut state, "half a li", &typed);
        state.wipe();
        assert!(!has(&state, "read this") && state.typed().is_empty() && state.shown.is_none());
        assert_eq!(state.unseal(me()), Err(SealError::Changed));
        // It may still be drawn, and typed in, until Chatty ends.
        type_text(&mut state, "x", &typed);
        assert!(!screen_text(&mut state).contains("read this"));
        drop(state);
        app.show(incoming("bob", "one more"));
    }

    /// Nobody has to be there for it, and it stays in memory: see `KEEP_LINES`.
    #[test]
    fn a_flood_at_a_locked_window_is_bounded_and_pushes_out_only_its_own() {
        let (app, chats, _received, typed) = at_bobs();
        chats.open(None);
        let from = |sender: &str, text: &str| Line { chat: Some("#friends".into()), ..incoming(sender, text) };
        assert!(app.state.lock().unwrap().lock(""));
        app.show(from("carol", "one of carol"));
        (0..KEEP_LINES + 500).for_each(|n| app.show(from("bob", &format!("m{n}."))));
        app.show(from("carol", "two of carol"));
        let mut state = app.state.lock().unwrap();
        assert_eq!(state.lines[&Some("#friends".into())].len(), KEEP_LINES + 1);
        handle(&mut state, Event::Paste("right".into()), &typed);
        enter(&mut state, &typed);
        assert!(state.door.lock.is_none() && !has(&state, "is not as it was"));
        let lines: Vec<String> = state.open_lines(Some("#friends")).iter().map(Line::text).collect();
        assert!(lines[0].ends_with("Older ones are gone: 502 of bob"), "{}", lines[0]);
        assert!(lines[1].ends_with("one of carol") && lines[KEEP_LINES].ends_with("two of carol"));
        assert!(lines[2..KEEP_LINES].iter().zip(502..).all(|(line, n)| line.ends_with(&format!(": m{n}."))));
    }

    #[test]
    fn a_line_that_is_missing_or_moved_since_the_lock_is_noticed() {
        let bob = Some("bob".to_owned());
        let spoil: [fn(&mut Vec<Kept>); 4] =
            [|_| (), |lines| drop(lines.remove(1)), |lines| lines.swap(0, 1), |lines| lines[2].gone = None];
        for (n, spoil) in spoil.into_iter().enumerate() {
            let (app, _, _received, typed) = at_bobs();
            assert!(app.state.lock().unwrap().lock(""));
            (0..3).for_each(|n| app.show(incoming("bob", &format!("m{n}."))));
            let mut state = app.state.lock().unwrap();
            spoil(state.lines.get_mut(&bob).unwrap());
            handle(&mut state, Event::Paste("right".into()), &typed);
            enter(&mut state, &typed);
            assert_eq!(has(&state, "is not as it was"), n == 1 || n == 2, "{n}");
        }
        // Moved to another chat.
        let (app, _, _received, typed) = at_bobs();
        assert!(app.state.lock().unwrap().lock(""));
        app.show(incoming("bob", "for bob's chat"));
        let mut state = app.state.lock().unwrap();
        let lines = state.lines.remove(&bob).unwrap();
        state.lines.insert(Some("carol".into()), lines);
        handle(&mut state, Event::Paste("right".into()), &typed);
        enter(&mut state, &typed);
        assert!(has(&state, "is not as it was") && !has(&state, "for bob's chat"));
    }

    #[test]
    fn what_came_while_it_was_covered_waits_until_you_saw_it() {
        let (app, _, _received, typed) = at_bobs();
        handle(&mut app.state.lock().unwrap(), Event::FocusLost, &typed);
        app.show(incoming("bob", "while you were away"));
        let mut state = app.state.lock().unwrap();
        let unread = |state: &State| state.lines[&Some("bob".into())].iter().filter(|kept| kept.read.is_none()).count();
        screen_text(&mut state);
        // Back, and typing before anything was drawn.
        handle(&mut state, Event::FocusGained, &typed);
        type_text(&mut state, "x", &typed);
        assert_eq!(unread(&state), 1);
        screen_text(&mut state);
        assert_eq!(unread(&state), 1, "seen, maybe by nobody");
        type_text(&mut state, "y", &typed);
        assert_eq!(unread(&state), 0);
    }

    /// Offline is offline, whatever the lock page says otherwise.
    #[test]
    fn a_lock_page_says_that_friends_reach_you_only_while_they_do() {
        let (app, _, _received, _typed) = at_bobs();
        let reach = "Friends can still reach"; // (then the line ends)
        for (connection, reached) in [("connected", true), ("offline until you type your passphrase", false), ("offline", false)] {
            app.set_connection(connection);
            let mut state = app.state.lock().unwrap();
            assert!(state.lock(""));
            let screen = screen_text(&mut state);
            assert!(screen.contains("Your passphrase opens your chats.") && screen.contains(reach) == reached, "{connection}: {screen}");
        }
    }

    #[test]
    fn a_passphrase_can_be_asked_for_without_a_lock() {
        let (app, _, mut received, typed) = at_bobs();
        app.show(incoming("bob", "read this"));
        let mut state = app.state.lock().unwrap();
        screen_text(&mut state);
        type_text(&mut state, "half a li", &typed);
        let check: Check = Arc::new(|typed| if *typed.text == *"right" { Ok(()) } else { Err("wrong passphrase".into()) });
        let mut answer = state.ask_for("To add dave".into(), check.clone());
        let screen = screen_text(&mut state);
        assert!(screen.contains("To add dave") && screen.contains("Esc cancel") && !screen.contains("read this"), "{screen}");
        type_text(&mut state, "wrong", &typed);
        enter(&mut state, &typed);
        assert!(screen_text(&mut state).contains("wrong passphrase") && answer.try_recv().is_err());
        type_text(&mut state, "right", &typed);
        enter(&mut state, &typed);
        assert_eq!(answer.try_recv(), Ok(true));
        assert!(has(&state, "read this") && state.typed() == "half a li" && !state.hidden());
        // Not after all.
        let mut answer = state.ask_for("To add dave".into(), check.clone());
        handle(&mut state, key(KeyCode::Esc), &typed);
        assert_eq!(answer.try_recv(), Ok(false));
        // The lock comes first, and still comes when nobody is there.
        let mut answer = state.ask_for("To add dave".into(), check.clone());
        state.tidy(Instant::now() + HOUR, SystemTime::now());
        assert!(state.door.lock.is_some());
        assert_eq!(answer.try_recv(), Ok(false));
        assert!(state.ask_for("To add dave".into(), check.clone()).try_recv().is_err() && state.door.asks.is_none(), "not while locked");
        type_text(&mut state, "right", &typed);
        enter(&mut state, &typed);
        // A change that is being made as it locks is told as it ends.
        let mut answer = state.ask_for("To add dave".into(), check);
        type_text(&mut state, "right", &typed);
        handle(&mut state, key(KeyCode::Enter), &typed);
        let trying = state.door.trying.take().unwrap();
        assert!(state.lock(""));
        assert!(answer.try_recv().is_err());
        state.tried(trying.page, Ok(()));
        assert_eq!(answer.try_recv(), Ok(true));
        assert!(state.door.lock.is_some() && state.seal.is_locked());
        handle(&mut state, ctrl('q'), &typed);
        assert_eq!(received.try_recv().unwrap(), Typed::Leave);
    }

    #[test]
    fn a_passphrase_from_before_the_computer_slept_opens_nothing() {
        let (app, _, _received, typed) = at_bobs();
        let told = Arc::new(Mutex::new(Vec::new()));
        let tells = told.clone();
        app.when_locked(Arc::new(move |locked| tells.lock().unwrap().push(locked)));
        let mut state = app.state.lock().unwrap();
        state.lock("a spy tool runs");
        type_text(&mut state, "right", &typed);
        handle(&mut state, key(KeyCode::Enter), &typed);
        let trying = state.door.trying.take().unwrap();
        assert!(state.lock_now("the computer went to sleep") && state.door.drain);
        assert_eq!(state.unseal(me()), Err(SealError::LockedAgain));
        assert!(state.seal.is_locked());
        state.tried(trying.page, Ok(()));
        let screen = screen_text(&mut state);
        assert!(screen.contains("a spy tool runs") && screen.contains("went to sleep") && screen.contains("locked again"), "{screen}");
        // Half typed ones go too, then or after a minute.
        for minute in [false, true] {
            type_text(&mut state, "rig", &typed);
            if minute {
                state.tidy(Instant::now() + HALF_TYPED, SystemTime::now());
            } else {
                state.lock_now("");
            }
            assert!(state.door.lock.as_ref().unwrap().secret.is_empty());
        }
        type_text(&mut state, "right", &typed);
        enter(&mut state, &typed);
        assert!(!state.hidden());
        assert_eq!(*told.lock().unwrap(), [true, false]);
    }

    #[test]
    fn what_was_typed_right_after_an_answer_outlives_a_lock() {
        for lock in [false, true] {
            let (app, _, _received, typed) = at_bobs();
            let mut state = app.state.lock().unwrap();
            state.wait_for(YES_OR_NO.into());
            state.asked.later();
            handle(&mut state, key(KeyCode::Enter), &typed);
            type_text(&mut state, "my next message", &typed);
            if lock {
                assert!(state.lock(""));
            }
            state.wait_for("you: ".into());
            if lock {
                state.unseal(me()).unwrap();
            }
            assert_eq!(state.input.value(&state.seal), "my next message", "locked: {lock}");
        }
    }

    #[test]
    fn the_first_key_after_a_lock_counts_however_late_it_comes() {
        let (app, _, _received, _typed) = at_bobs();
        let (sends, mut events) = tokio::sync::mpsc::unbounded_channel();
        let mut state = app.state.lock().unwrap();
        sends.send(Box::new(key(KeyCode::Char('x')))).unwrap();
        assert!(state.lock_now("") && crate::app::before_a_frame(&mut state, &mut events));
        assert!(events.is_empty(), "typed before it locked");
        assert!(!state.door.drain, "what comes now is the passphrase");
        sends.send(Box::new(key(KeyCode::Char('r')))).unwrap();
        assert!(!crate::app::before_a_frame(&mut state, &mut events) && events.len() == 1);
    }

    #[test]
    fn all_that_is_kept_goes_under_the_new_key_at_each_unlock() {
        let (app, _, _received, typed) = at_bobs();
        let mut state = app.state.lock().unwrap();
        type_text(&mut state, "a draft", &typed);
        let mut other = Input::default();
        other.set(&state.seal, "for carol");
        state.drafts.insert(Some("carol".into()), other);
        (state.warning, state.asking) = (Some(Said::new(&state.seal, "careful")), Some(Said::new(&state.seal, "add dave?")));
        for _ in 0..2 {
            assert!(state.lock(""));
            state.unseal(me()).unwrap();
            let state = &mut *state;
            let seal = &state.seal;
            assert_eq!(state.input.value(seal), "a draft");
            assert_eq!(state.drafts[&Some("carol".into())].value(seal), "for carol");
            assert_eq!([&state.warning, &state.asking].map(|said| said.as_ref().unwrap().text(seal)), ["careful", "add dave?"]);
        }
    }

    #[test]
    fn without_a_passphrase_to_open_it_nothing_locks() {
        let (app, _) = app();
        assert!(!app.lock("") && !app.state.lock().unwrap().lock(""));
    }

    #[test]
    fn it_locks_when_nobody_is_there_and_keeps_what_nobody_read() {
        let (app, _, _received, typed) = at_bobs();
        let (start, clock) = (Instant::now(), SystemTime::now());
        app.state.lock().unwrap().tidy(start, clock);
        app.show(incoming("bob", "seen"));
        screen_text(&mut app.state.lock().unwrap());
        type_text(&mut app.state.lock().unwrap(), "x", &typed);
        app.show(incoming("bob", "shown to an empty chair"));
        let mut state = app.state.lock().unwrap();
        screen_text(&mut state);
        let minutes = |n: u64| Duration::from_secs(60 * n);
        state.tidy(start + minutes(9), clock + minutes(9));
        assert!(!state.hidden());
        state.tidy(start + minutes(11), clock + minutes(11));
        assert!(state.door.lock.is_some());
        assert!(screen_text(&mut state).contains("1 new message"));
        handle(&mut state, Event::Paste("right".into()), &typed);
        enter(&mut state, &typed);
        assert!(!has(&state, "seen") && has(&state, "empty chair"));
        // The computer slept: only one of the clocks went on.
        state.tidy(Instant::now(), SystemTime::now() + HOUR);
        assert!(state.door.lock.is_some());
        // Told not to.
        state.door.lock = None;
        state.habits.lock_after = None;
        state.tidy(start + 9 * HOUR, clock + 9 * HOUR);
        assert!(state.door.lock.is_none());
    }

    #[test]
    fn what_you_read_goes_after_a_time() {
        let (app, _, _received, typed) = at_bobs();
        app.show(incoming("bob", "an old one"));
        app.show(incoming("carol", "not opened"));
        app.show(notice("WARNING: look out"));
        let mut state = app.state.lock().unwrap();
        state.habits.lock_after = None;
        screen_text(&mut state);
        type_text(&mut state, "sent", &typed);
        handle(&mut state, key(KeyCode::Enter), &typed);
        type_text(&mut state, "a draft", &typed);
        let (now, clock) = (Instant::now(), SystemTime::now());
        state.tidy(now + HOUR / 2, clock);
        assert!(has(&state, "an old one") && state.input.has_history());
        state.tidy(now + HOUR * 2, clock);
        assert!(!has(&state, "an old one") && has(&state, "not opened"));
        assert!(!state.input.has_history() && state.typed() == "a draft");
        assert!(state.door.forget && state.shown.is_none());
        assert_eq!(state.lines[&None].len(), 1, "a warning stays in Home");
    }

    #[test]
    fn clearing_forgets_one_chat_or_all() {
        let (app, _, _received, typed) = at_bobs();
        app.show(incoming("bob", "from bob"));
        app.show(incoming("carol", "from carol"));
        type_text(&mut app.state.lock().unwrap(), "sent", &typed);
        handle(&mut app.state.lock().unwrap(), key(KeyCode::Enter), &typed);
        type_text(&mut app.state.lock().unwrap(), "half a li", &typed);
        assert!(Screen::clear(&app, Clear::Chat(Some("bob".into()))));
        {
            let state = app.state.lock().unwrap();
            assert!(!has(&state, "from bob") && has(&state, "from carol") && !state.input.has_history() && state.input.is_empty());
        }
        Screen::clear(&app, Clear::All);
        let mut state = app.state.lock().unwrap();
        assert!(state.lines.is_empty() && state.unread.is_empty());
        let screen = screen_text(&mut state);
        assert!(screen.contains("write to bob") && !screen.contains("from"), "{screen}");
        drop(state);
        app.show(incoming("bob", "a new one"));
        assert!(screen_text(&mut app.state.lock().unwrap()).contains("a new one"));
    }

    #[test]
    fn habits_come_from_the_environment() {
        let habits = |change: fn(&mut Protection)| {
            let mut chosen = Protection::default();
            change(&mut chosen);
            Habits::from(chosen)
        };
        assert_eq!(
            habits(|_| ()),
            Habits { cover: true, lock_away: false, lock_after: Some(Duration::from_secs(600)), clear_after: Some(HOUR) }
        );
        let never = habits(|chosen| (chosen.cover, chosen.lock_after, chosen.clear_after) = (false, 0, 0));
        assert_eq!(never, Habits { cover: false, lock_away: false, lock_after: None, clear_after: None });
        assert_eq!(habits(|chosen| chosen.lock_after = 2).lock_after, Some(Duration::from_secs(120)));
    }

    #[test]
    fn the_door_fits_every_window() {
        let (app, _, _received, typed) = at_bobs();
        let mut state = app.state.lock().unwrap();
        for locked in [false, true] {
            state.door.away = true;
            if locked {
                state.lock(&"why ".repeat(40));
                type_text(&mut state, &"x".repeat(80), &typed);
            }
            for (width, height) in [(1, 1), (10, 3), (20, 8), (80, 24), (240, 70)] {
                render(&mut Buffer::empty(Rect::new(0, 0, width, height)), &mut state);
            }
        }
    }
}
