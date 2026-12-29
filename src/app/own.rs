// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The chat in Chatty's own window: what its pages do. The list, the chat and what stands in front of both are laid out in
//! `own/view.rs`, the pages beside the list in `own/pages.rs`.
//!
//! What happens in the window becomes the same [`Event`]s that a terminal has, and goes by the same two guards first: the
//! panic key, and the door with its lock and cover (see `private`). Only what gets past both reaches a page. A page never
//! acts by itself on what the chat has to check: it sends an [`Act`], and waits for what [`Came`] of it. As Chatty locks,
//! the page closes, what was typed on it is wiped, and an answer still on its way finds nobody who waits for it.

use super::private::Trying;
use super::*;
use crate::cli::{empty_secret, Typed as Passphrase, MAX_SECRET_BYTES};
use crate::surface::{FromWindow, Pointer, ToWindow};
use crate::ui::theme::STEP;
use crate::ui::{self, Did, Field, Hands};
use std::hash::BuildHasher;

mod pages;
mod view;

/// A field of a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Slot {
    Code,
    Name,
    Old,
    New,
    Again,
    Bridges,
}

/// Everything in the window that can be used.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Tap {
    /// A chat, by its key. None: what Chatty said.
    Chat(Option<String>),
    Go(Page),
    /// Add a friend, from a page that needs one. (Not the same as the plus over the list: Tab tells buttons apart by this.)
    AddFirst,
    Lock,
    Back,
    /// The menu of the chat, and closing any menu.
    More,
    Beside,
    Write,
    Send,
    Attach,
    /// Down to what came while you read back.
    Newest,
    CloseWarning,
    Clear,
    Remove(String),
    Numbers(String),
    Slot(Slot),
    CopyCode,
    Check,
    Person(String),
    MakeGroup,
    AddPerson(String),
    Different,
    Same,
    KeepAddress,
    TakeAddress,
    Guard(bool),
    Reach,
    Pick(Pop),
    Choose(Choice),
    ChangePassphrase,
    MakeCode,
    Written,
    ShowAgain,
    CodeTyped,
    Drop,
    SaveBridges,
    NoBridges,
    OpenProfile(String),
    MakeProfile,
    Erase,
    /// On the pages in front of the chats: Enter, and Esc.
    Open,
    Cancel,
}

/// What is over a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Pop {
    Chat,
    Away,
    LockAfter,
    ClearAfter,
}

/// What is beside the list of chats.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Page {
    Chat,
    Add,
    Group,
    /// Someone else for the group of this name.
    AddTo(String),
    Compare(Compare),
    Address {
        name: String,
        had: String,
        new: String,
        code: String,
    },
    Settings,
    Passphrase,
    /// First your passphrase, then the code to write down, then the code typed back.
    Code(Step),
    Bridges,
    Profiles,
    Guard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    Ask,
    Show,
    Type,
}

/// Further down than any page goes: its end is found as it is laid out.
const END: i32 = 1 << 24;

/// To the code of someone you have, with nothing new in it.
const KNOWN: &str = "You have this friend already, with this address.";

/// What is said on a page.
pub(super) struct Told {
    pub text: String,
    pub wrong: bool,
}

pub(super) struct Own {
    pub size: (u16, u16),
    pub hands: Hands<Tap>,
    pub page: Page,
    pub pop: Option<Pop>,
    pub fields: Vec<(Slot, Field)>,
    /// What AltGr typed in the passphrase you have (see [`Passphrase`]).
    alt_gr: Zeroizing<String>,
    /// Who is to be in the new group.
    pub members: Vec<String>,
    pub told: Option<Told>,
    /// The recovery code, while it is shown and typed back.
    pub code: Option<Zeroizing<String>>,
    pub settings: Option<Settings>,
    /// Which way you just turned the switch for friends, and the number of that act.
    pub reach: Option<(u32, bool)>,
    /// The number of the act whose answer the page waits for.
    waits: Option<u32>,
    last: u32,
    /// How far down the page is, and how far it could be.
    pub down: i32,
    pub most: i32,
    /// How far the list of chats is.
    pub list: i32,
    /// How far up from the newest message, and what was there when that was laid out.
    pub up: i32,
    pub laid: (Option<String>, usize),
    /// A key moved to something that may have to be scrolled to.
    pub look_for: bool,
    /// The chats, as the window's question about a file knows them. No names: they stay as Chatty locks.
    numbers: Vec<u64>,
    names: std::hash::RandomState,
    /// Where the keyboard was before the window was covered, and whether it was marked.
    pub before: Option<(Tap, bool)>,
    /// The setting you just chose, and the number of that act.
    chosen: Option<(u32, Choice)>,
    /// For the window itself.
    out: Vec<ToWindow>,
    /// The chat has something of a page that closed.
    drop_code: bool,
    /// The first chat was opened.
    begun: bool,
}

impl Own {
    pub fn new(size: (u16, u16)) -> Own {
        Own {
            size,
            hands: Hands::default(),
            page: Page::Chat,
            pop: None,
            fields: Vec::new(),
            alt_gr: empty_secret(),
            members: Vec::new(),
            told: None,
            code: None,
            settings: None,
            reach: None,
            waits: None,
            last: 0,
            down: 0,
            most: 0,
            list: 0,
            up: 0,
            laid: (None, 0),
            look_for: false,
            numbers: Vec::new(),
            names: Default::default(),
            before: None,
            chosen: None,
            out: Vec::new(),
            drop_code: false,
            begun: false,
        }
    }

    /// Another page, with nothing typed on it yet.
    pub fn go(&mut self, page: Page) {
        let secret = || Field::secret(MAX_SECRET_BYTES);
        let same_code = matches!((&self.page, &page), (Page::Code(_), Page::Code(Step::Show | Step::Type)));
        self.fields = match &page {
            Page::Add => vec![(Slot::Code, Field::plain())],
            Page::Group | Page::Profiles => vec![(Slot::Name, Field::plain())],
            Page::Passphrase => vec![(Slot::Old, secret()), (Slot::New, secret()), (Slot::Again, secret())],
            Page::Code(Step::Ask) => vec![(Slot::Old, secret())],
            Page::Code(Step::Type) => vec![(Slot::Code, Field::plain())],
            Page::Bridges => vec![(Slot::Bridges, Field::plain())],
            _ => vec![],
        };
        if !same_code {
            self.drop_code |= self.code.take().is_some();
        }
        if page == Page::Bridges {
            if let (Some(settings), Some(field)) = (&self.settings, self.fields.first_mut()) {
                field.1.set(&settings.bridges);
            }
        }
        self.alt_gr = empty_secret();
        self.members.clear();
        (self.pop, self.told, self.waits) = (None, None, None);
        (self.down, self.most, self.look_for) = (0, 0, false);
        self.hands.go_to(None);
        self.page = page;
    }

    /// Chatty locks: nothing of a page is left, and no answer is waited for.
    pub fn close(&mut self) {
        self.go(Page::Chat);
        self.hands.forget();
        (self.settings, self.reach, self.up, self.laid, self.before) = (None, None, 0, (None, 0), None);
        self.out.clear();
    }

    /// Passphrases that are half typed go.
    pub fn forget_secrets(&mut self) {
        self.fields.iter_mut().filter(|(_, field)| field.secret).for_each(|(_, field)| field.clear());
        self.alt_gr = empty_secret();
    }

    pub fn field(&self, slot: Slot) -> Option<&Field> {
        self.fields.iter().find(|(known, _)| *known == slot).map(|(_, field)| field)
    }

    fn typed_in(&self, slot: Slot) -> &str {
        self.field(slot).map_or("", Field::text)
    }

    fn focused_field(&mut self) -> Option<(Slot, &mut Field)> {
        let Some(Tap::Slot(slot)) = self.hands.focus() else { return None };
        let slot = *slot;
        self.fields.iter_mut().find(|(known, _)| *known == slot).map(|(slot, field)| (*slot, field))
    }

    /// Whether the page waits for an answer: until then it does nothing else.
    pub fn busy(&self) -> bool {
        self.waits.is_some()
    }

    fn say(&mut self, text: impl Into<String>, wrong: bool) {
        self.told = Some(Told { text: text.into(), wrong });
        // It has to be seen, also in a small window: in the settings it is said at the top, elsewhere under the buttons.
        self.down = if self.page == Page::Settings { 0 } else { END };
    }

    /// The number of a chat for the window. It stays the same as long as Chatty is open.
    pub fn number_of(&mut self, key: &str) -> u32 {
        let name = self.names.hash_one(key);
        let at = self.numbers.iter().position(|known| *known == name).unwrap_or_else(|| {
            self.numbers.push(name);
            self.numbers.len() - 1
        });
        at as u32
    }

    /// The passphrase you have, as you typed it. Its field is empty then.
    fn passphrase(&mut self) -> Passphrase {
        let mut text = empty_secret();
        text.push_str(self.typed_in(Slot::Old));
        self.fields.iter_mut().filter(|(slot, _)| *slot == Slot::Old).for_each(|(_, field)| field.clear());
        Passphrase { text, alt_gr: std::mem::replace(&mut self.alt_gr, empty_secret()) }
    }
}

impl State {
    pub(super) fn chat_numbered(&self, number: u32) -> Option<Conversation> {
        let own = self.own.as_ref()?;
        let name = own.numbers.get(usize::try_from(number).ok()?)?;
        self.list.iter().find(|chat| key_of(Some(chat)).is_some_and(|key| own.names.hash_one(key) == *name)).cloned()
    }

    fn own(&mut self) -> &mut Own {
        self.own.as_mut().expect("only called with a window of its own")
    }

    /// As the chat starts: the first friend's chat, or, without any, the page to add one.
    fn begin(&mut self, typed: &Typing) {
        if self.own().begun || self.chats.as_ref().is_none_or(|chats| chats.key(None).is_none()) {
            return;
        }
        self.own().begun = true;
        if self.current().is_some() {
            return;
        }
        match self.list.first().cloned() {
            Some(first) => self.select(Some(first), typed),
            None => self.own().go(Page::Add),
        }
    }

    /// Send an act. `waits`: the page does nothing else until it is answered.
    pub(super) fn send(&mut self, act: Act, waits: bool, typed: &Typing) {
        let own = self.own();
        own.last = own.last.wrapping_add(1);
        if waits {
            (own.waits, own.told) = (Some(own.last), None);
        }
        let number = own.last;
        self.waiting.ask(number, act);
        let _ = typed.send(Typed::Do(number));
    }

    /// Say it where you are looking.
    fn tell(&mut self, text: String, wrong: bool) {
        if text.is_empty() {
            return;
        }
        if self.own().page == Page::Chat {
            self.show(notice(&text));
        } else {
            self.own().say(text, wrong);
        }
    }

    /// The answer to an act.
    pub(super) fn came(&mut self, number: u32, came: Came, typed: &Typing) {
        if self.waiting.holds(number) {
            return self.message_came(number, came);
        }
        let Some(own) = &mut self.own else { return };
        let awaited = own.waits == Some(number);
        if awaited {
            own.waits = None;
        }
        own.reach.take_if(|(asked, _)| *asked == number);
        // (else it is heard of a little later, with what other programs of yours chose)
        if let (Some((_, choice)), Came::Done | Came::Said(_)) = (own.chosen.take_if(|(asked, _)| *asked == number), &came) {
            self.habits.take(choice);
        }
        match came {
            Came::Settings(settings) if self.door.lock.is_none() => self.own().settings = Some(*settings),
            // It was asked for before Chatty locked, or before you went to another page.
            _ if !awaited => {
                if matches!(came, Came::Code(_)) {
                    self.send(Act::CodeDropped, false, typed);
                }
                match came {
                    Came::Said(text) => self.tell(text, false),
                    Came::Refused(text) => self.tell(text, true),
                    _ => {}
                }
            }
            Came::Settings(_) => {}
            Came::Done | Came::Sent(_) | Came::Said(_) => {
                let mut text = if let Came::Said(text) = came { text } else { String::new() };
                self.refresh();
                let own = self.own();
                match own.page.clone() {
                    Page::Passphrase | Page::Code(_) | Page::Bridges | Page::Guard | Page::Address { .. } | Page::AddTo(_) => {
                        // (the code counts from now on: there is nothing to drop)
                        own.code = None;
                        let back = match own.page {
                            Page::Address { .. } | Page::AddTo(_) => Page::Chat,
                            _ => Page::Settings,
                        };
                        own.go(back);
                    }
                    // Of someone new there would be numbers to compare.
                    Page::Add => {
                        own.fields.iter_mut().for_each(|(_, field)| field.clear());
                        if text.is_empty() {
                            text = KNOWN.into();
                        }
                    }
                    // The friend was removed, or is one already: there is nothing left to compare.
                    Page::Compare(compare) => {
                        own.go(Page::Chat);
                        if text.is_empty() && compare.code.is_some() {
                            text = KNOWN.into();
                        }
                    }
                    Page::Profiles => {
                        own.fields.iter_mut().for_each(|(_, field)| field.clear());
                        if text.is_empty() {
                            text = "It opens in a window of its own.".into();
                        }
                    }
                    _ => {}
                }
                if matches!(self.own().page, Page::Settings | Page::Profiles) {
                    self.send(Act::Look, false, typed);
                }
                self.tell(text, false);
            }
            Came::Refused(text) => {
                if self.own().page == Page::Settings {
                    self.send(Act::Look, false, typed);
                }
                self.tell(text, true);
            }
            Came::Compare(compare) => {
                self.own().go(Page::Compare(compare));
                self.asked = Question::asked();
            }
            Came::Address { name, had, new, code } => {
                self.own().go(Page::Address { name, had, new, code });
                self.asked = Question::asked();
            }
            Came::Code(code) => {
                self.own().go(Page::Code(Step::Show));
                self.own().code = Some(code);
            }
            Came::Talk(chat) => {
                self.refresh();
                self.own().go(Page::Chat);
                self.select(Some(chat), typed);
            }
        }
    }

    // --- what happens in the window ------------------------------------------------------

    /// Something happened in the window.
    fn happens(&mut self, what: FromWindow, typed: &Typing) {
        let none = KeyModifiers::NONE;
        match what {
            FromWindow::Size { .. } | FromWindow::Shown(_) | FromWindow::Wiped | FromWindow::Alive => {}
            FromWindow::Closed => self.leave(typed),
            FromWindow::Front(true) => self.event(Event::FocusGained, typed),
            FromWindow::Front(false) => self.event(Event::FocusLost, typed),
            // In a terminal these leave. In a window they mean something else to most.
            FromWindow::Key(key) if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'd')) => {}
            FromWindow::Key(key) => self.event(Event::Key(key), typed),
            FromWindow::Typed(text) => {
                for c in text.chars().filter(|c| !c.is_control()) {
                    self.event(Event::Key(KeyEvent::new(KeyCode::Char(c), none)), typed);
                }
            }
            FromWindow::Pasted(text) => self.event(Event::Paste(text.as_str().into()), typed),
            FromWindow::Pointer { what, x, y } => {
                let kind = match what {
                    Pointer::Pressed => MouseEventKind::Down(MouseButton::Left),
                    Pointer::Released => MouseEventKind::Up(MouseButton::Left),
                    Pointer::Moved => MouseEventKind::Moved,
                    Pointer::Wheel(by) if by >= 0 => MouseEventKind::ScrollUp,
                    Pointer::Wheel(_) => MouseEventKind::ScrollDown,
                    Pointer::Left => {
                        self.own().hands.pointer(what, x, y);
                        return;
                    }
                };
                let (column, row) = (x.max(0) as u16, y.max(0) as u16);
                let event = Event::Mouse(MouseEvent { kind, column, row, modifiers: none });
                if self.panic.takes(&event, Instant::now()) {
                    return;
                }
                let door = self.door.page().is_some();
                if self.at_the_door(&event, typed) && !(door && self.door.page().is_some()) {
                    self.own().hands.pointer(Pointer::Left, x, y);
                    return;
                }
                if matches!(what, Pointer::Pressed) && self.asked.click_too_soon() {
                    return;
                }
                if let Pointer::Wheel(by) = what {
                    self.wheel(by.into(), x.into());
                }
                if let Did::Do(tap) = self.own().hands.pointer(what, x, y) {
                    self.tap(tap, typed);
                }
            }
        }
    }

    fn wheel(&mut self, by: i32, x: i32) {
        let own = self.own();
        if x < view::side(own.size.0.into()) {
            own.list = (own.list - by).max(0); // (the end is found as it is laid out)
        } else if own.page == Page::Chat {
            own.up = (own.up + by).max(0);
        } else {
            own.down = (own.down - by).clamp(0, own.most);
        }
    }

    /// A key, a paste, or the window coming to the front, by the guards.
    fn event(&mut self, event: Event, typed: &Typing) {
        if self.panic.takes(&event, Instant::now()) {
            return;
        }
        if let (Event::Key(key), true) = (&event, self.door.page().is_some()) {
            // Tab goes between the buttons of that page. All else is typed.
            let on_button = self.own().hands.focus().is_some() && !self.own().hands.in_field();
            let tabs = matches!(key.code, KeyCode::Tab | KeyCode::BackTab);
            if tabs || (on_button && matches!(key.code, KeyCode::Enter | KeyCode::Char(' '))) {
                if let Did::Do(tap) = self.own().hands.key(key) {
                    self.tap(tap, typed);
                }
                return;
            }
        }
        self.hear(std::slice::from_ref(&event));
        if self.at_the_door(&event, typed) {
            return;
        }
        self.follow();
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Release => {}
            Event::Key(key) if !leaves(&key) && self.asked.too_soon() => {}
            Event::Key(key) => self.key(key, typed),
            Event::Paste(_) if self.asked.too_soon() => {}
            Event::Paste(text) => self.paste_in(&text),
            _ => {}
        }
    }

    fn paste_in(&mut self, text: &str) {
        if self.own().pop.is_some() {
            return;
        }
        if self.writes() {
            return self.input.insert(&self.seal, &text.replace(['\r', '\n', '\t'], " "));
        }
        let own = self.own();
        let Some((slot, field)) = own.focused_field() else { return };
        let fits = match slot {
            Slot::Bridges => field.insert(&text.replace('\r', "").replace('\t', " ")),
            _ => field.insert(text.trim_matches(['\r', '\n'])),
        };
        if !fits {
            own.say("That is too long.", true);
        }
    }

    /// Whether what is typed is for the open chat.
    fn writes(&mut self) -> bool {
        let there = self.current().is_some();
        let own = self.own();
        own.page == Page::Chat && own.pop.is_none() && there && matches!(own.hands.focus(), None | Some(Tap::Write))
    }

    fn key(&mut self, key: KeyEvent, typed: &Typing) {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::F(_) => return, // (F1 opens a menu that only a terminal has)
            KeyCode::Up if alt => return self.step_chat(-1, typed),
            KeyCode::Down if alt => return self.step_chat(1, typed),
            KeyCode::Char('l') if control => {
                self.lock("");
                return;
            }
            KeyCode::Char('q') if control => return self.leave(typed),
            KeyCode::Char('n') if control => return self.step_chat(1, typed),
            KeyCode::Char('p') if control => return self.step_chat(-1, typed),
            KeyCode::Esc if self.own().pop.is_some() => return self.tap(Tap::Beside, typed),
            KeyCode::Esc if self.own().page != Page::Chat => return self.tap(Tap::Back, typed),
            KeyCode::PageUp | KeyCode::PageDown => {
                let page = (i32::from(self.own().size.1) / 2).max(STEP);
                return self.wheel(if key.code == KeyCode::PageUp { page } else { -page }, i32::MAX);
            }
            _ => {}
        }
        if self.writes() {
            let empty = self.input.is_empty() && self.input.browsing.is_none();
            match key.code {
                KeyCode::Enter => return self.tap(Tap::Send, typed),
                // Nothing typed: the arrows go through your friends.
                KeyCode::Up | KeyCode::Down if empty => return self.step_chat(if key.code == KeyCode::Up { -1 } else { 1 }, typed),
                KeyCode::Tab | KeyCode::BackTab => {}
                _ => return handle_key(self, key, typed),
            }
        }
        let own = self.own();
        if let Some((slot, field)) = own.focused_field() {
            let before = field.text().len();
            if field.key(&key) {
                if slot == Slot::Old {
                    Passphrase::heard(&mut own.alt_gr, &key);
                }
                own.told = None;
                return;
            }
            if matches!(key.code, KeyCode::Char(_)) && !control && before > 0 {
                return own.say("That is too long.", true);
            }
        }
        own.look_for = true;
        if let Did::Do(tap) = own.hands.key(&key) {
            self.tap(tap, typed);
        }
    }

    fn step_chat(&mut self, step: isize, typed: &Typing) {
        // What Chatty said is between them only if there is something.
        let all = self.listed();
        let here = self.open_key();
        let Some(count) = (!all.is_empty()).then_some(all.len() as isize) else { return };
        let now = all.iter().position(|chat| key_of(chat.as_ref()) == here).unwrap_or(0) as isize;
        let next = all[(now + step).rem_euclid(count) as usize].clone();
        self.tap(Tap::Chat(key_of(next.as_ref())), typed);
    }

    /// The chats in the list. What Chatty said comes last, and only if there is something.
    pub(super) fn listed(&self) -> Vec<Option<Conversation>> {
        let said = self.lines.get(&None).is_some_and(|lines| !lines.is_empty());
        self.list.iter().cloned().map(Some).chain(said.then_some(None)).collect()
    }

    // --- what the buttons do -------------------------------------------------------------

    fn tap(&mut self, tap: Tap, typed: &Typing) {
        // Leaving a page is always possible, and so is what its chat does not have to answer.
        let waits = self.own().busy();
        let page = self.own().page.clone();
        match tap {
            Tap::Open => {
                self.at_the_door(&Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)), typed);
            }
            Tap::Cancel => {
                self.at_the_door(&Event::Key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)), typed);
            }
            Tap::Chat(key) => {
                let chat = self.listed().into_iter().find(|chat| key_of(chat.as_ref()) == key);
                let Some(chat) = chat else { return };
                let own = self.own();
                own.go(Page::Chat);
                own.up = 0;
                self.select(chat, typed);
            }
            Tap::Go(page) => {
                let look = matches!(page, Page::Settings | Page::Profiles);
                self.own().go(page);
                if look {
                    self.send(Act::Look, false, typed);
                }
            }
            Tap::AddFirst => self.own().go(Page::Add),
            Tap::Lock => {
                self.lock("");
            }
            Tap::Back => {
                let settings = matches!(page, Page::Passphrase | Page::Code(_) | Page::Bridges | Page::Profiles | Page::Guard);
                let back = match page {
                    Page::Compare(Compare { code: Some(_), .. }) | Page::Address { .. } | Page::Group => Page::Add,
                    _ if settings => Page::Settings,
                    _ => Page::Chat,
                };
                self.own().go(back);
            }
            Tap::More => self.pop(Some(Pop::Chat)),
            Tap::Pick(pop) => self.pop(Some(pop)),
            Tap::Beside => self.pop(None),
            // Typing goes there: a click has done that already, and Enter in the field before it does it so.
            Tap::Write | Tap::Slot(_) => self.own().hands.go_to(Some(tap)),
            Tap::Send => {
                self.own().up = 0;
                self.own().hands.go_to(Some(Tap::Write));
                let text = Zeroizing::new(self.input.take(&self.seal));
                if let (false, Some(to)) = (text.trim().is_empty(), self.current()) {
                    let own = self.own();
                    own.last = own.last.wrapping_add(1);
                    let number = own.last;
                    self.waiting.write(&self.seal, number, to, text.trim());
                    let _ = typed.send(Typed::Do(number));
                }
            }
            Tap::Newest => {
                self.own().up = 0;
                self.own().hands.go_to(Some(Tap::Write));
            }
            Tap::Attach => self.own().out.push(ToWindow::PickFile),
            Tap::CloseWarning => self.warning = None,
            Tap::Clear => {
                self.pop(None);
                let key = self.open_key();
                self.clear(Clear::Chat(key));
                self.own().up = 0;
            }
            Tap::CopyCode => {
                let Some(code) = self.chats.as_ref().and_then(|chats| chats.invite()) else { return };
                let own = self.own();
                own.out.push(ToWindow::Copy(code.into()));
                own.say("Copied. Send it to your friend within five minutes.", false);
            }
            Tap::Person(name) => {
                let members = &mut self.own().members;
                match members.iter().position(|member| *member == name) {
                    Some(at) => drop(members.remove(at)),
                    None => members.push(name),
                }
            }
            Tap::Different => {
                let Page::Compare(Compare { name, code, .. }) = page else { return };
                if code.is_some() {
                    self.own().go(Page::Add);
                    self.own().say(
                        format!("{name} is not added: someone may be in between. Ask {name} for the code again, in another way."),
                        true,
                    );
                } else {
                    self.own().say(
                        format!("Someone may be in between. Write nothing more to {name} here: remove {name}, and add them again with a new code."),
                        true,
                    );
                }
            }
            Tap::KeepAddress => {
                self.own().go(Page::Add);
                self.own().say("The address you had stays.", false);
            }
            Tap::Written => self.own().go(Page::Code(Step::Type)),
            Tap::ShowAgain => self.own().go(Page::Code(Step::Show)),
            Tap::Erase => {
                self.panic.ask(Instant::now());
                self.own().hands.forget();
            }
            _ if waits => {}
            tap => self.ask(tap, page, typed),
        }
    }

    fn pop(&mut self, pop: Option<Pop>) {
        let own = self.own();
        own.pop = pop;
        own.hands.go_to(None);
    }

    /// What the chat has to do, once the page knows all it needs for that.
    fn ask(&mut self, tap: Tap, page: Page, typed: &Typing) {
        // ("Chatty · name · ...")
        let name = self.title.split(" · ").nth(1).unwrap_or_default().to_owned();
        let own = self.own();
        let text = |own: &Own, slot| own.typed_in(slot).trim().to_owned();
        let act = match (tap, page) {
            (Tap::Check, _) => {
                let code = text(own, Slot::Code);
                if code.is_empty() {
                    return own.say("Paste your friend's code first.", true);
                }
                Act::Check(code)
            }
            (Tap::Numbers(name), _) => {
                own.pop = None;
                Act::Numbers(name)
            }
            (Tap::Remove(name), _) => {
                own.pop = None;
                Act::Remove(name)
            }
            (Tap::MakeGroup, _) => {
                let (name, members) = (text(own, Slot::Name), own.members.clone());
                if name.is_empty() {
                    return own.say("Give the group a name.", true);
                }
                if members.is_empty() {
                    return own.say("Choose who is in it.", true);
                }
                Act::NewGroup { name, members }
            }
            (Tap::AddPerson(member), Page::AddTo(group)) => Act::GroupAdd { group, member },
            (Tap::Same, Page::Compare(Compare { code: Some(code), .. })) => Act::Add(code),
            (Tap::Same, _) => return own.go(Page::Chat),
            (Tap::TakeAddress, Page::Address { code, had, .. }) => Act::Readdress { code, had },
            (Tap::Guard(on), _) => Act::Guard(on),
            (Tap::Reach, _) => {
                // (it can take a minute, and the page can be used meanwhile)
                if own.reach.is_none() {
                    let on = !view::reachable(self);
                    self.send(Act::Reach(on), false, typed);
                    let own = self.own();
                    own.reach = Some((own.last, on));
                }
                return;
            }
            (Tap::Choose(choice), _) => {
                own.pop = None;
                self.send(Act::Choose(choice), true, typed);
                let own = self.own();
                own.chosen = Some((own.last, choice));
                return;
            }
            (Tap::ChangePassphrase, _) => {
                let (new, again) = (own.typed_in(Slot::New), own.typed_in(Slot::Again));
                let wrong = match () {
                    () if own.typed_in(Slot::Old).is_empty() => Some("Type the passphrase you have first."),
                    () if new.is_empty() => Some("Type a new one, twice."),
                    () if new != again => Some("Those two were not the same."),
                    () => None,
                };
                let new = Zeroizing::new(new.to_owned());
                if let Some(wrong) = wrong {
                    return own.say(wrong, true);
                }
                // The chat looks at that too. Here the passphrase you have needn't be typed again for it.
                if let Some(weakness) = crate::words::weakness(&new, &name) {
                    own.fields.iter_mut().filter(|(slot, _)| *slot != Slot::Old).for_each(|(_, field)| field.clear());
                    own.hands.go_to(Some(Tap::Slot(Slot::New)));
                    return own.say(weakness, true);
                }
                let old = own.passphrase();
                own.forget_secrets();
                Act::Passphrase(old, new)
            }
            (Tap::MakeCode, _) if own.typed_in(Slot::Old).is_empty() => return own.say("Type your passphrase first.", true),
            (Tap::MakeCode, _) => Act::NewCode(own.passphrase()),
            (Tap::CodeTyped, _) => Act::CodeWritten(Zeroizing::new(text(own, Slot::Code))),
            (Tap::Drop, _) => {
                own.code = None;
                Act::CodeDropped
            }
            (Tap::SaveBridges, _) => {
                let bridges = text(own, Slot::Bridges);
                if bridges.is_empty() {
                    return own.say("Paste the lines you got from bridges.torproject.org.", true);
                }
                Act::Bridges(bridges)
            }
            (Tap::NoBridges, _) => Act::Bridges(String::new()),
            (Tap::OpenProfile(name), _) => Act::OpenProfile(name),
            (Tap::MakeProfile, _) => {
                let name = text(own, Slot::Name);
                if name.is_empty() {
                    return own.say("Give the profile a name.", true);
                }
                Act::NewProfile(name)
            }
            _ => return,
        };
        self.send(act, true, typed);
    }
}

/// Whether it is something you typed, pasted, or did with the mouse.
fn yours(what: &FromWindow) -> bool {
    matches!(what, FromWindow::Key(_) | FromWindow::Typed(_) | FromWindow::Pasted(_) | FromWindow::Pointer { .. })
}

/// What is left to do for the window and the chat after something happened.
fn settle(state: &mut State, window: &mut ui::Window, typed: &Typing) -> std::io::Result<()> {
    if std::mem::take(&mut state.own().drop_code) {
        state.send(Act::CodeDropped, false, typed);
    }
    let locked = state.hidden();
    for what in std::mem::take(&mut state.own().out) {
        if !locked {
            window.send(what)?;
        }
    }
    Ok(())
}

/// Whether this goes unheard, as Chatty has just locked by itself: it was typed for another page. The panic key counts always.
fn too_late(state: &State, what: &FromWindow) -> bool {
    let panics = matches!(what, FromWindow::Key(key) if key.code == KeyCode::Char('x') && key.modifiers == KeyModifiers::CONTROL);
    yours(what) && !panics && !state.panic.asks(Instant::now())
}

/// The window: lays its pages out, and hears what you do, until you leave.
pub(super) async fn run(
    mut window: ui::Window,
    state: Arc<Mutex<State>>,
    typed: Typing,
    redraw: Arc<Notify>,
    leaving: Arc<AtomicBool>,
    wiped: Arc<Condvar>,
) -> std::io::Result<()> {
    let mut refresh = tokio::time::interval(REFRESH);
    let far = Duration::from_secs(3600);
    let mut closed = false; // by you: what fails from then on is no news
    let result = loop {
        if leaving.load(Ordering::SeqCst) {
            break Ok(());
        }
        let picture = {
            let mut state = state.lock().unwrap();
            state.own().size = window.size();
            state.begin(&typed);
            if std::mem::take(&mut state.door.drain) {
                // Typed before Chatty locked by itself: no part of your passphrase.
                while let Some(what) = window.at_once() {
                    if !too_late(&state, &what) {
                        state.happens(what, &typed);
                    }
                }
            }
            if std::mem::take(&mut state.door.forget) {
                if let Err(e) = window.wipe() {
                    break Err(e);
                }
            } else if window.is_wiped() && !state.door.wiped {
                state.door.wiped = true;
                wiped.notify_all();
            }
            // It may have answered while nobody looked, as before the chat began, or while the computer slept.
            while window.deadline().is_some_and(|by| Instant::now() >= by) {
                match window.at_once() {
                    Some(what) if too_late(&state, &what) => {}
                    Some(what) => state.happens(what, &typed),
                    None => break,
                }
            }
            if window.deadline().is_some_and(|by| Instant::now() >= by) {
                // It hangs, or is no window of ours any more. The keys are gone from here already, and the chat ends.
                window.end();
                state.wipe();
                break Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "it did not forget what it showed, and was ended"));
            }
            if let Err(e) = settle(&mut state, &mut window, &typed) {
                break Err(e);
            }
            window.ready().then(|| state.picture())
        };
        if let Some(picture) = picture {
            if let Err(e) = window.show(picture) {
                break Err(e);
            }
        }
        // What you read or typed stays in no register of a thread that has nothing to do now.
        crate::hardening::scrub_stack();
        let next = [window.deadline(), window.next_try()].into_iter().flatten().min().unwrap_or_else(|| Instant::now() + far);
        tokio::select! {
            what = window.next() => {
                let Some(what) = what else { break Err(std::io::ErrorKind::UnexpectedEof.into()) };
                closed |= matches!(what, FromWindow::Closed);
                let mut now = state.lock().unwrap();
                if now.door.drain && too_late(&now, &what) {
                    continue; // (it locked just as this came: it goes as the rest does)
                }
                now.own().size = window.size();
                now.happens(what, &typed);
                if let Some(erase) = now.panic.take_meant() {
                    drop(now);
                    // At once: the window is closed by its end.
                    let _ = std::thread::spawn(move || erase()).join();
                    wipe_now();
                    crate::locked::wipe_all();
                    std::process::exit(0);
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
            _ = redraw.notified() => {}
            _ = refresh.tick() => {
                crate::integrity::still_looking();
                let mut state = state.lock().unwrap();
                state.refresh();
                state.tidy(Instant::now(), SystemTime::now());
            }
            _ = tokio::time::sleep_until(next.into()) => {}
        }
    };
    state.lock().unwrap().wipe_window();
    if window.wipe().is_ok() {
        ui::leave(window);
    }
    if closed {
        return Ok(());
    }
    result
}

#[cfg(test)]
mod tests;
