// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What keeps the chats from other eyes: a cover while you are in another
//! window, a lock that only your passphrase opens, and messages that go once
//! you have read them.
//!
//! A line counts as read when it was on the screen and you did something after
//! that. So what comes while you are away stays until you are back, however
//! often the window locks meanwhile. The lock is a door in front of the chats:
//! what you have not read yet, and what you have half written, is still in
//! Chatty's memory behind it.

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::ops::Deref;
use std::time::SystemTime;

use zeroize::Zeroizing;

use super::*;
use crate::cli::{empty_secret, push_secret, Typed as Passphrase, MAX_SECRET_BYTES};
use crate::keystore::Protection;
use crate::screen::{notice, Clear};

/// Says whether a passphrase is yours, or why not. Slow, as key files are.
pub type Check = Arc<dyn Fn(Passphrase) -> Result<(), String> + Send + Sync>;

/// How the window looks after itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Habits {
    /// Cover the chats while another window is in front.
    pub cover: bool,
    /// Lock after this long without a key or click (None: only when told to).
    pub lock_after: Option<Duration>,
    /// Forget a line this long after you read it (None: when you lock or leave).
    pub clear_after: Option<Duration>,
}

impl From<Protection> for Habits {
    /// From your signed store, and nothing else: a variable could come from any program of yours.
    fn from(chosen: Protection) -> Habits {
        let minutes = |minutes: u32| (minutes > 0).then(|| Duration::from_secs(60 * u64::from(minutes)));
        Habits { cover: chosen.cover, lock_after: minutes(chosen.lock_after), clear_after: minutes(chosen.clear_after) }
    }
}

impl ChatApp {
    /// Cover, lock and forget as `chosen` says. Until this is called: as by default.
    pub fn look_after_itself(&self, chosen: Protection) {
        self.state.lock().unwrap().habits = chosen.into();
    }
}

/// A line of a chat, and what became of it.
pub(super) struct Kept {
    line: Line,
    /// It is, or was, on the screen.
    pub drawn: bool,
    read: Option<Instant>,
    /// The first line of a chat that held more: how many lines are gone, by who wrote them.
    pub gone: Option<Gone>,
}

/// Whose a line is, where a full chat has to lose some.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Writer {
    You,
    Friend(String),
    Notice,
    Warning,
}

type Gone = BTreeMap<Writer, usize>;

/// A chat holds no more: the oldest line goes of whoever has the most there, so that
/// nobody can push out what others wrote. The first line then says so.
pub(super) fn drop_one(lines: &mut Vec<Kept>) {
    let Some(note) = lines.first().map(|line| line.gone.clone()) else { return };
    let first = usize::from(note.is_some());
    let writers: Vec<Writer> = lines[first..].iter().map(Kept::writer).collect();
    let mut counts = Gone::new();
    writers.iter().for_each(|writer| *counts.entry(writer.clone()).or_default() += 1);
    let most = counts.values().max().copied();
    let Some(index) = writers.iter().position(|writer| counts.get(writer).copied() == most) else { return };
    let mut gone = note.unwrap_or_default();
    *gone.entry(writers[index].clone()).or_default() += 1;
    lines.remove(first + index);
    let note = Kept::note_of(gone);
    match first {
        0 => lines.insert(0, note),
        _ => lines[0] = note,
    }
}

impl Kept {
    /// What you wrote yourself you have read.
    pub fn new(line: Line) -> Kept {
        let own = line.parts.iter().any(|(style, _)| *style == Style::Own);
        Kept { line, drawn: false, read: own.then(Instant::now), gone: None }
    }

    /// Says that a chat held more than it can.
    pub fn note_of(gone: Gone) -> Kept {
        let whose = |(writer, count): (&Writer, &usize)| match writer {
            Writer::You => format!("{count} of your own"),
            Writer::Friend(name) => format!("{count} of {name}"),
            Writer::Notice => format!("{count} of Chatty's notices"),
            Writer::Warning => format!("{count} of its warnings"),
        };
        let whose = gone.iter().map(whose).collect::<Vec<_>>().join(", ");
        let text = format!("Chatty keeps {} lines of a chat. Older ones are gone: {whose}", super::KEEP_LINES);
        Kept { gone: Some(gone), ..Kept::new(notice(&text)) }
    }

    /// Shown elsewhere too, where it waits for you to read it.
    pub fn copy(line: Line) -> Kept {
        Kept { read: Some(Instant::now()), ..Kept::new(line) }
    }

    fn writer(&self) -> Writer {
        let friend = self.line.parts.iter().find(|(style, _)| *style == Style::Sender);
        match friend {
            Some((_, name)) => Writer::Friend(name.trim().to_owned()),
            None if self.line.parts.iter().any(|(style, _)| *style == Style::Own) => Writer::You,
            None if self.line.is_warning() => Writer::Warning,
            None => Writer::Notice,
        }
    }

    /// Whether it goes once read. Security warnings stay in Home until you clear it.
    fn passes(&self, home: bool) -> bool {
        !(home && self.line.is_warning())
    }
}

impl Deref for Kept {
    type Target = Line;
    fn deref(&self) -> &Line {
        &self.line
    }
}

impl Borrow<Line> for Kept {
    fn borrow(&self) -> &Line {
        &self.line
    }
}

/// The page that asks for your passphrase, instead of the chats.
pub(super) struct Lock {
    why: String,
    secret: Zeroizing<String>,
    alt_gr: Zeroizing<String>,
    said: String,
    busy: bool,
}

/// What stands in front of the chats.
#[derive(Default)]
pub(super) struct Door {
    pub check: Option<Check>,
    pub lock: Option<Lock>,
    /// Another window is in front.
    pub away: bool,
    /// A passphrase to be checked.
    pub trying: Option<Passphrase>,
    /// When you last did something, by both clocks: the first stands still while the computer sleeps.
    active: Option<(Instant, SystemTime)>,
    /// The drawn window has to go from memory too.
    pub forget: bool,
}

/// Erases your keys from the disk, and returns what to say about it.
pub type Erase = Arc<dyn Fn() -> String + Send + Sync>;

/// What you type after Ctrl-X to erase your keys.
const WORD: &str = "erase";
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

    /// The page instead of the chats.
    pub fn draw(&self, buf: &mut Buffer) {
        let area = buf.area;
        let mut canvas = Canvas { buf };
        canvas.clear();
        let (x, mut y) = (if area.width >= 60 { 8 } else { 2 }, if area.height >= 22 { 5 } else { 1 });
        let room = (i32::from(area.width) - x - 2).clamp(1, 60) as usize;
        canvas.text(x, y, "Erase your keys from this computer?", bold(ALARM));
        y += 2;
        y = canvas.paragraph(x, y, room, "Your identity, contacts, groups, settings and address go, for good. Files you received, the program and your other profiles stay.", ink(ASH)) + 1;
        y = canvas.paragraph(x, y, room, &format!("To do it now, type: {WORD}"), bold(BONE)) + 1;
        let typed = self.asked.map_or(0, |(_, typed)| typed);
        canvas.text(x, y, &WORD[..typed], bold(ALARM));
        canvas.text(x, y + 2, "Any other key: nothing is erased.", ink(ASH));
    }
}

impl State {
    /// Whether the chats must not be seen now.
    pub(super) fn hidden(&self) -> bool {
        self.door.away || self.door.lock.is_some()
    }

    /// Lock the window, if it is not locked yet. False if nothing could open it again.
    pub(super) fn lock(&mut self, why: &str) -> bool {
        if self.door.check.is_none() {
            return false;
        }
        if let Some(lock) = &mut self.door.lock {
            if lock.why.is_empty() {
                lock.why = why.to_owned();
            }
            return true;
        }
        self.door.lock =
            Some(Lock { why: why.to_owned(), secret: empty_secret(), alt_gr: empty_secret(), said: String::new(), busy: false });
        if !self.answering {
            self.menu = None; // a question still wants its answer afterwards
        }
        self.drop_lines(|kept| kept.read.is_some());
        for input in self.drafts.values_mut().chain([&mut self.input]) {
            input.forget_history(|_| true);
        }
        // Shown, but maybe to an empty chair: it waits for you.
        self.lines.values_mut().flatten().for_each(|kept| kept.drawn = false);
        self.wipe_window();
        true
    }

    /// What came of the passphrase you typed.
    pub(super) fn tried(&mut self, result: Result<(), String>) {
        let Some(lock) = &mut self.door.lock else { return };
        match result {
            Ok(()) => {
                self.door.lock = None;
                self.stay();
                if self.question {
                    self.asked = Question::asked(); // what you typed was not for it
                }
            }
            Err(why) => (lock.busy, lock.said) = (false, why),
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
                if self.habits.cover && !self.door.away {
                    self.door.away = true;
                    self.wipe_window();
                }
                return true;
            }
            Event::FocusGained => {
                self.door.away = false;
                return true;
            }
            Event::Resize(..) => return true,
            // The mouse passes over windows that are not in front, too.
            Event::Mouse(mouse) if self.door.away && !matches!(mouse.kind, MouseEventKind::Down(_)) => return true,
            Event::Key(key) if key.kind == KeyEventKind::Release => return true,
            _ => {}
        }
        // Some terminals do not say that you are back, but only you can type.
        let was_away = std::mem::take(&mut self.door.away);
        if self.door.lock.is_some() {
            self.stay();
            self.unlock_with(event, typed);
            return true;
        }
        if !was_away {
            self.read();
        }
        self.stay();
        was_away && matches!(event, Event::Mouse(_)) // a click on what could not be seen
    }

    /// What AltGr types in your passphrase, as [`Passphrase`] needs to know it.
    pub(super) fn hear(&mut self, events: &[Event]) {
        if let Some(lock) = &mut self.door.lock {
            events.iter().filter_map(Event::as_key_event).for_each(|key| Passphrase::heard(&mut lock.alt_gr, &key));
        }
    }

    fn unlock_with(&mut self, event: &Event, typed: &Typing) {
        if let Event::Key(key) = event {
            if leaves(key) {
                let _ = typed.send(Typed::Leave);
                return;
            }
        }
        let Some(lock) = self.door.lock.as_mut().filter(|lock| !lock.busy) else { return };
        let mut fits = true;
        match event {
            Event::Paste(text) => fits = push_secret(&mut lock.secret, text.trim_end_matches(['\r', '\n'])),
            Event::Mouse(mouse) if mouse.kind == MouseEventKind::Down(MouseButton::Right) => return self.paste(),
            Event::Key(key) => match key.code {
                KeyCode::Enter if lock.secret.is_empty() => return,
                KeyCode::Enter => {
                    let text = std::mem::replace(&mut lock.secret, empty_secret());
                    let alt_gr = std::mem::replace(&mut lock.alt_gr, empty_secret());
                    lock.busy = true;
                    self.door.trying = Some(Passphrase { text, alt_gr });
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
            if self.drop_lines(|kept| kept.read.is_some_and(old)) {
                self.wipe_window();
            }
            for input in self.drafts.values_mut().chain([&mut self.input]) {
                input.forget_history(old);
            }
        }
        let (active, active_clock) = *self.door.active.get_or_insert((now, clock));
        let idle = now.saturating_duration_since(active).max(clock.duration_since(active_clock).unwrap_or_default());
        if self.door.lock.is_none() && self.habits.lock_after.is_some_and(|after| idle >= after) {
            self.lock("");
        }
    }

    /// Forget one chat, or all of them, at once.
    pub(super) fn clear(&mut self, what: Clear) {
        match what {
            Clear::Chat(key) => {
                self.lines.remove(&key);
                self.unread.retain(|(chat, _)| Some(chat) != key.as_ref());
                if key.is_none() {
                    self.warning.clear();
                }
                let input = if key == self.input_of && !self.answering { Some(&mut self.input) } else { self.drafts.get_mut(&key) };
                if let Some(input) = input {
                    input.forget_history(|_| true);
                }
            }
            Clear::All => {
                self.lines.clear();
                self.unread.clear();
                self.drafts.clear();
                self.input = Input::default();
                self.warning.clear();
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
            lines.retain(|kept| !(kept.passes(chat.is_none()) && goes(kept)));
            gone |= lines.len() < before;
        }
        if gone {
            (self.motion.below, self.motion.arrived) = (None, None);
            self.scroll(0); // there may be less to read back
        }
        gone
    }

    /// Everything that was drawn goes from memory, not only from the screen.
    fn wipe_window(&mut self) {
        (self.shown, self.before, self.over) = (None, None, None);
        (self.motion.page, self.motion.menu) = (None, None);
        self.spots.clear();
        self.hint.clear();
        self.door.forget = true;
    }

    /// Messages that wait for you.
    fn waiting(&self) -> usize {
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
        let Some(lock) = &self.door.lock else {
            canvas.text(x, y, "Chatty is covered", bold(BONE));
            y = canvas.paragraph(x, y + 2, room, "Come back to this window to see your chats.", ink(ASH));
            canvas.text(x, y + 1, &waiting, bold(VIOLET));
            return;
        };
        canvas.text(x, y, "Chatty is locked", bold(BONE));
        y += 2;
        if !lock.why.is_empty() {
            y = canvas.paragraph(x, y, room, &crate::screen::displayable(&lock.why), ink(ALARM)) + 1;
        }
        y = canvas.paragraph(x, y, room, "Your passphrase opens your chats. Friends can still reach you.", ink(ASH));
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
            canvas.paragraph(x, y, room, "Unlocking", ink(LIME))
        } else if !lock.said.is_empty() {
            canvas.paragraph(x, y, room, &crate::screen::displayable(&lock.said), ink(ALARM))
        } else {
            y
        };
        canvas.text(x, y + 1, "Enter open   Ctrl-Q quit", ink(ASH));
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{app, ctrl, incoming, key, screen_text, Chats};
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    /// The app with bob's chat open, and a passphrase, "right".
    fn at_bobs() -> (ChatApp, Arc<Chats>, mpsc::UnboundedReceiver<Typed>, Typing) {
        let (app, chats) = app();
        app.open_with(Arc::new(|typed| if *typed.text == *"right" { Ok(()) } else { Err("wrong passphrase".into()) }));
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
        if let Some(passphrase) = state.door.trying.take() {
            let result = state.door.check.clone().unwrap()(passphrase);
            state.tried(result);
        }
    }

    fn has(state: &State, text: &str) -> bool {
        state.lines.values().flatten().any(|kept| kept.text().contains(text))
    }

    #[test]
    fn only_the_panic_key_and_then_the_whole_word_erases() {
        let (app, _chats, mut received, typed) = at_bobs();
        let mut state = app.state.lock().unwrap();
        // Without anything to erase with, there is no such key.
        handle(&mut state, ctrl('x'), &typed);
        type_text(&mut state, "erase", &typed);
        assert!(state.panic.take_meant().is_none() && state.input.value() == "erase");
        state.input.set("");
        state.panic.erase = Some(Arc::new(|| "erased".into()));
        // Nearly: the wrong word, the key held down, another key on the way, a paste, a release.
        type_text(&mut state, "erase", &typed);
        assert_eq!(state.input.value(), "erase", "in a message it is a word like others");
        state.input.set("");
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
            state.input.set("");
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
        assert_eq!((state.current().unwrap().name(), state.input.value().as_str()), ("carol", ""));
        type_text(&mut state, "hi carol", &typed);
        handle(&mut state, key(KeyCode::Enter), &typed);
        handle(&mut state, ctrl('p'), &typed);
        assert_eq!((state.input.value().as_str(), state.input.cursor), ("only for bob", 11));
        // what was sent to carol does not come up for bob
        handle(&mut state, key(KeyCode::Up), &typed);
        assert_eq!(state.input.value(), "only for bob");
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
        assert_eq!(state.input.value(), "n", "typed here, and no more than that");
        handle(&mut state, ctrl('p'), &typed);
        assert_eq!(state.input.value(), "only for bob");
    }

    #[test]
    fn nothing_is_kept_of_someone_you_removed() {
        let (app, chats) = app();
        let (typed, _received) = mpsc::unbounded_channel();
        app.show(incoming("bob", "from bob"));
        app.show(incoming("dave", "from dave"));
        let mut state = app.state.lock().unwrap();
        state.input_of = Some("dave".into()); // as if his chat was open until now
        state.input.set("for dave");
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
        assert!(!state.hidden() && state.input.value() == "x");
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
            assert!(!has(&state, "read this") && has(&state, "not read"));
            assert!(state.input.history.is_empty() && state.shown.is_none());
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
        assert!(!has(&state, "seen") && has(&state, "empty chair"));
        assert!(screen_text(&mut state).contains("1 new message"));
        // The computer slept: only one of the clocks went on.
        state.door.lock = None;
        state.stay();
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
        assert!(has(&state, "an old one") && !state.input.history.is_empty());
        state.tidy(now + HOUR * 2, clock);
        assert!(!has(&state, "an old one") && has(&state, "not opened"));
        assert!(state.input.history.is_empty() && state.input.value() == "a draft");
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
        assert!(Screen::clear(&app, Clear::Chat(Some("bob".into()))));
        {
            let state = app.state.lock().unwrap();
            assert!(!has(&state, "from bob") && has(&state, "from carol") && state.input.history.is_empty());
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
        assert_eq!(habits(|_| ()), Habits { cover: true, lock_after: Some(Duration::from_secs(600)), clear_after: Some(HOUR) });
        let never = habits(|chosen| (chosen.cover, chosen.lock_after, chosen.clear_after) = (false, 0, 0));
        assert_eq!(never, Habits { cover: false, lock_after: None, clear_after: None });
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
