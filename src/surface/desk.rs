// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the window part does about each thing that happens, without a word to the system: so it can be tested anywhere.
//!
//! `windows` says what happened and carries out what comes back. The question whether to send a file is decided here, too.

use std::collections::VecDeque;
use std::mem;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use secret_input::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use zeroize::Zeroizing;

use super::{FromWindow, Picture, Pointer, Shape, ToWindow};
use crate::files::Look;
use crate::parts::wire::{Id, WindowAsks, WindowGets, MAX_CLIPBOARD, MAX_SIDE, MAX_TYPED};
use notes::{About, Laid, Lit, Place, Press};

mod notes;

/// Something that happened.
#[derive(Debug, PartialEq, Eq)]
pub enum Happens {
    /// The window has this size now, in points.
    Sized {
        width: u16,
        height: u16,
    },
    /// `again`: it is held down. `own`: it is a key of this computer. If not, a program pressed it, as one for remote help
    /// or a keyboard on the screen does.
    Key {
        key: KeyEvent,
        again: bool,
        own: bool,
    },
    Typed(Zeroizing<String>),
    Pasted(Zeroizing<String>),
    /// `own`: as with a key.
    Pointer {
        what: Pointer,
        x: i16,
        y: i16,
        own: bool,
    },
    /// The window came to the front, or went from there.
    Front(bool),
    /// The window was moved.
    Moved,
    /// The person closes it.
    Close,
    Dropped(PathBuf),
    /// The part with your keys says so.
    Said(ToWindow),
    /// The launcher says so.
    Told(WindowGets),
    /// What was painted last is on the screen.
    Painted,
    /// It is as late as it was asked to be woken.
    Time,
}

/// Something to do about it, in this order.
#[derive(Debug, PartialEq, Eq)]
pub enum Does {
    Send(FromWindow),
    Ask(WindowAsks),
    /// Paint what there is to see now.
    Paint,
    /// Wipe all pixels, letters and waiting keys, then send `Wiped`.
    Wipe,
    Copy(Zeroizing<String>),
    /// Close the window and end.
    End,
}

/// The window's links to the other parts. Nothing here waits.
pub trait Link: Send + Sync {
    /// To the part with your keys. An error: it is gone.
    fn send(&self, what: FromWindow) -> std::io::Result<()>;
    /// The next thing it said, if there is one.
    fn next(&self) -> Option<ToWindow>;
    /// To the launcher.
    fn ask(&self, what: WindowAsks) -> std::io::Result<()>;
    /// The next thing it said.
    fn told(&self) -> Option<WindowGets>;
    /// One of the two is gone.
    fn is_over(&self) -> bool;
    /// Call this whenever there is something new, from any thread.
    fn wake_with(&self, wake: Box<dyn Fn() + Send + Sync>);
}

/// After a click or a key the button for files works for this long.
const MEANT: Duration = Duration::from_secs(1);
/// So long everything has to be seen, and stand still, before it takes a click or Enter: so nobody answers what they had no
/// time to read, with a click that was meant for something else.
const SETTLED: Duration = Duration::from_millis(500);
/// How long something of no more consequence is to be read.
const NOTED: Duration = Duration::from_secs(8);
/// After a file was picked, the window may take this long to come back to the front.
const BACK_WITHIN: Duration = Duration::from_secs(1);
/// So many warnings are kept. The launcher tells each thing once.
const MOST_WARNINGS: usize = 16;

/// The one file at a time that the launcher is asked for.
#[derive(Default)]
enum Files {
    #[default]
    None,
    /// The launcher is asked, for this chat. The answer is still to come. And whether the file was dropped.
    Asked(To, bool),
    /// The answer is still to come, but the window was wiped since: whatever it is, nobody hears of it.
    Late,
    Question(Question),
}

/// Who gets the file, as it was when it was picked or dropped.
#[derive(Clone)]
struct To {
    chat: u32,
    who: Zeroizing<String>,
    place: Place,
}

struct Question {
    to: To,
    id: Id,
    name: Zeroizing<String>,
    size: u64,
    look: Look,
    /// Enter says yes. (Tab changes it.)
    yes: bool,
    /// It is shown which one Enter presses.
    keyed: bool,
    /// A program said yes, not a mouse or key of this computer: so the question says what it takes.
    not_so: bool,
}

/// What lies over the picture and is used now: only one of them takes clicks and keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Top {
    Over,
    Question,
    Warning,
}

/// Where the mouse went down.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Down {
    Nowhere,
    /// On something of the window part's own. None: on no button, or too early. And whether it was a mouse of this computer.
    Own(Option<Press>, bool),
}

/// The window's own mind: what is shown, what is asked, and since when.
pub struct Desk {
    size: (u16, u16),
    front: bool,
    /// The part with your keys was not told yet that the window is not in front: the one to pick a file in is. If the chats
    /// are to be hidden then, they would be wiped, and the file with them.
    withheld: bool,
    /// Now nothing is picked any more, and it is told then.
    tell_at: Option<Instant>,
    /// What the part with your keys shows. None: nothing yet, or it was wiped.
    shown: Option<Picture>,
    /// That is not on the screen yet.
    unseen: bool,
    /// Who gets a file, in the picture on the screen.
    files_to: Option<To>,
    /// The last click or key that went to the part with your keys, until it opened something.
    meant: Option<Instant>,
    files: Files,
    warnings: VecDeque<String>,
    noted: Option<(Zeroizing<String>, Instant)>,
    over: Option<String>,
    /// What is on top, and since when it stands still in sight.
    top: Option<Top>,
    settled: Option<Instant>,
    /// Its buttons were last drawn as ones that can be used.
    ready: bool,
    /// The mouse is on this button of it.
    hover: Option<Press>,
    down: Down,
    /// The part with your keys thinks that the mouse is on its picture.
    inside: bool,
    /// The key that answered something may still be held down: until the next is pressed, nobody hears of it.
    held: bool,
}

impl Default for Desk {
    fn default() -> Desk {
        Desk {
            size: (0, 0),
            front: false,
            withheld: false,
            tell_at: None,
            shown: None,
            unseen: false,
            files_to: None,
            meant: None,
            files: Files::None,
            warnings: VecDeque::new(),
            noted: None,
            over: None,
            top: None,
            settled: None,
            ready: false,
            hover: None,
            down: Down::Nowhere,
            inside: false,
            held: false,
        }
    }
}

/// What came of one thing that happened.
#[derive(Default)]
struct Out {
    does: Vec<Does>,
    paint: bool,
}

impl Out {
    fn send(&mut self, what: FromWindow) {
        self.does.push(Does::Send(what));
    }

    fn ask(&mut self, what: WindowAsks) {
        self.does.push(Does::Ask(what));
    }
}

impl Desk {
    pub fn new() -> Desk {
        Desk::default()
    }

    /// This happened, just now. What to do about it, in this order.
    pub fn happens(&mut self, what: Happens, now: Instant) -> Vec<Does> {
        let mut out = Out::default();
        self.look_at(what, now, &mut out);
        if self.noted.as_ref().is_some_and(|(_, until)| now >= *until) {
            self.noted = None;
            out.paint = true;
        }
        if self.withheld && !matches!(self.files, Files::Asked(..)) {
            let at = *self.tell_at.get_or_insert(now + BACK_WITHIN);
            if now >= at {
                (self.withheld, self.tell_at) = (false, None);
                out.send(FromWindow::Front(false));
            }
        }
        // Whatever is on top now, and wasn't before, has to be seen first.
        let top = self.top_now();
        if self.top != top {
            self.top = top;
            self.unsettle();
            out.paint = true;
        }
        let ready = self.is_ready(now);
        if self.ready != ready {
            self.ready = ready;
            out.paint |= top.is_some();
        }
        if out.paint {
            out.does.push(Does::Paint);
        }
        out.does
    }

    /// What there is to see now. None: nothing yet, or it was wiped.
    pub fn picture(&self) -> Option<Picture> {
        if self.over.is_some() {
            let (width, height) = self.size;
            let shapes = self.laid().map(|laid| laid.shapes).unwrap_or_default();
            return Some(Picture { width, height, shapes, ..Picture::default() });
        }
        let mut picture = self.shown.clone()?;
        picture.shapes.extend(self.noted().into_iter().flat_map(|laid| laid.shapes));
        if self.top == Some(Top::Question) {
            // What is typed goes nowhere else now, so no cursor says that it does.
            picture.shapes.retain(|shape| !matches!(shape, Shape::Cursor { .. }));
            picture.shapes.extend(self.warning(Lit::default()).into_iter().flat_map(|laid| laid.shapes));
        }
        picture.shapes.extend(self.laid().into_iter().flat_map(|laid| laid.shapes));
        Some(picture)
    }

    /// When to say [`Happens::Time`], if nothing happens before.
    pub fn wake_at(&self) -> Option<Instant> {
        let settles = self.settled.filter(|_| self.front && !self.ready && self.can_be_answered()).map(|since| since + SETTLED);
        let fades = self.noted.as_ref().map(|(_, until)| *until);
        [settles, fades, self.tell_at].into_iter().flatten().min()
    }

    fn look_at(&mut self, what: Happens, now: Instant, out: &mut Out) {
        match what {
            Happens::Sized { width, height } => {
                let size = (width.min(MAX_SIDE), height.min(MAX_SIDE));
                if self.size != size {
                    self.size = size;
                    self.unsettle();
                    out.paint = true;
                    out.send(FromWindow::Size { width: size.0, height: size.1 });
                }
            }
            Happens::Key { key, again, own } => self.key(key, (again, own), now, out),
            Happens::Typed(text) => {
                if self.is_heard(now) {
                    if *text == " " {
                        out.ask(WindowAsks::Used); // (it can press a button)
                    }
                    type_out(&text, out);
                }
            }
            Happens::Pasted(text) => {
                if self.is_heard(now) && !text.is_empty() {
                    if text.len() > MAX_CLIPBOARD {
                        self.note("That is too long to paste.", now, out);
                    } else {
                        out.send(FromWindow::Pasted(text));
                    }
                }
            }
            Happens::Pointer { what, x, y, own } => self.pointer(what, (x, y), own, now, out),
            Happens::Front(front) => {
                self.front = front;
                self.down = Down::Nowhere;
                self.settle_anew(now);
                if !front && matches!(self.files, Files::Asked(..)) {
                    self.withheld = true;
                } else if mem::take(&mut self.withheld) && front {
                    self.tell_at = None;
                } else {
                    self.tell_at = None;
                    out.send(FromWindow::Front(front));
                }
            }
            Happens::Moved => self.settle_anew(now),
            Happens::Close => {
                self.leave(out);
                if self.over.is_none() {
                    out.send(FromWindow::Closed);
                }
                out.does.push(Does::End);
            }
            Happens::Dropped(path) => self.dropped(path, now, out),
            Happens::Said(what) => self.said(what, now, out),
            Happens::Told(what) => self.told(what, now, out),
            Happens::Painted => self.painted(now, out),
            Happens::Time => {}
        }
    }

    fn said(&mut self, what: ToWindow, now: Instant, out: &mut Out) {
        match what {
            ToWindow::Show(picture) => {
                if self.over.is_none() {
                    self.shown = Some(picture);
                    self.unseen = true;
                    out.paint = true;
                }
            }
            ToWindow::Wipe => {
                self.wipe(out);
                out.paint |= self.over.is_some();
            }
            ToWindow::PickFile => {
                let meant = self.meant.is_some_and(|at| now.saturating_duration_since(at) <= MEANT);
                if meant && matches!(self.files, Files::None) && self.over.is_none() {
                    if let Some(to) = self.files_to.clone() {
                        // (one click opens one)
                        self.meant = None;
                        self.files = Files::Asked(to, false);
                        out.ask(WindowAsks::Pick);
                    }
                }
            }
            ToWindow::Copy(text) => out.does.push(Does::Copy(text)),
            ToWindow::Alive => out.send(FromWindow::Alive),
        }
    }

    fn told(&mut self, what: WindowGets, now: Instant, out: &mut Out) {
        match what {
            WindowGets::File { id, name, size, look, agreed } => {
                let name = Zeroizing::new(name);
                match mem::take(&mut self.files) {
                    // (the launcher asked, and named who gets it. It does so only for a drop.)
                    Files::Asked(to, true) if agreed => out.ask(WindowAsks::Send { id, chat: to.chat }),
                    Files::Asked(to, dropped) => {
                        // A drop can come from any program, or by a slip of the hand: then Enter says no.
                        let question = Question { to, id, name, size, look, yes: !dropped, keyed: dropped, not_so: false };
                        self.files = Files::Question(question);
                    }
                    // Nobody asked for it, or the window was wiped since. An open question stays.
                    before => {
                        if !matches!(before, Files::Late) {
                            self.files = before;
                        }
                        out.ask(WindowAsks::Leave { id });
                    }
                }
            }
            WindowGets::Nothing => self.answered(),
            WindowGets::Refused { why } => {
                let why = Zeroizing::new(why);
                let late = matches!(self.files, Files::Late);
                self.answered();
                if !late {
                    self.note(&why, now, out);
                }
            }
            WindowGets::Warning { why } => {
                if !self.warnings.contains(&why) && self.warnings.len() < MOST_WARNINGS {
                    self.warnings.push_back(why);
                    out.paint = true;
                }
            }
            WindowGets::Over { why } => {
                if self.over.is_none() {
                    // (nobody is there any more to hear of a file)
                    self.files = Files::None;
                    self.wipe(out);
                    self.over = Some(why);
                    out.paint = true;
                }
            }
        }
    }

    /// The launcher's answer came, and there is no file.
    fn answered(&mut self) {
        if matches!(self.files, Files::Asked(..) | Files::Late) {
            self.files = Files::None;
        }
    }

    /// Forget what was shown, typed and asked. Warnings stay: they are the launcher's, and hold nothing of yours.
    fn wipe(&mut self, out: &mut Out) {
        self.leave(out);
        if matches!(self.files, Files::Asked(..)) {
            self.files = Files::Late;
        }
        (self.shown, self.files_to, self.noted, self.meant) = (None, None, None, None);
        self.unseen = false;
        self.inside = false;
        self.down = Down::Nowhere;
        self.held = true; // (a key that is down now was meant for what is gone)
        out.does.push(Does::Wipe);
    }

    /// No to the question, if there is one.
    fn leave(&mut self, out: &mut Out) {
        if let Files::Question(Question { id, .. }) = self.files {
            self.files = Files::None;
            out.ask(WindowAsks::Leave { id });
        }
    }

    fn painted(&mut self, now: Instant, out: &mut Out) {
        if let Some(picture) = self.shown.as_ref().filter(|_| self.unseen) {
            self.unseen = false;
            self.files_to = picture.files.as_ref().map(|to| To {
                chat: to.chat,
                who: to.name.clone(),
                place: Place::of(to.strip, (picture.width, picture.height)),
            });
            out.send(FromWindow::Shown(picture.number));
        }
        if self.top.is_some() {
            self.settled.get_or_insert(now);
        }
    }

    fn dropped(&mut self, path: PathBuf, now: Instant, out: &mut Out) {
        if self.shown.is_none() || self.over.is_some() {
            return;
        }
        match self.files {
            Files::None => match self.files_to.clone() {
                Some(to) => {
                    out.ask(WindowAsks::Dropped { path, to: to.who.to_string() });
                    self.files = Files::Asked(to, true);
                }
                None => self.note("Open a chat first, then drop the file there.", now, out),
            },
            Files::Asked(..) | Files::Late | Files::Question(_) => self.note("One file at a time.", now, out),
        }
    }

    fn note(&mut self, text: &str, now: Instant, out: &mut Out) {
        self.noted = Some((Zeroizing::new(text.to_owned()), now + NOTED));
        out.paint = true;
    }

    fn key(&mut self, key: KeyEvent, (again, own): (bool, bool), now: Instant, out: &mut Out) {
        let pressed = key.kind == KeyEventKind::Press;
        if pressed && !again {
            self.held = false;
        }
        // Locking and the panic key: always, whatever is shown, asked or wiped.
        if is_urgent(&key) {
            if self.over.is_none() {
                out.send(FromWindow::Key(key));
            }
            return;
        }
        let plain = !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        match self.top {
            Some(top @ (Top::Over | Top::Question)) => {
                if !pressed || again {
                    return;
                }
                let took = plain && self.own_key(top, key.code, own, now, out);
                if !took && top == Top::Question {
                    // They are writing, and an Enter that follows is meant for that.
                    self.settle_anew(now);
                }
                self.held = true;
                return;
            }
            Some(Top::Warning) if pressed && !again && plain && key.code == KeyCode::Esc && self.is_ready(now) => {
                self.press(Press::Close, own, out);
                self.held = true;
                return;
            }
            _ => {}
        }
        // (a letter that no keyboard has would have the whole link refused)
        let sound = match key.code {
            KeyCode::Char(letter) => !letter.is_control(),
            KeyCode::F(number) => (1..=24).contains(&number),
            _ => true,
        };
        if self.shown.is_none() || self.held || !sound {
            return;
        }
        if pressed && !again {
            self.meant = Some(now);
            if key.code == KeyCode::Enter {
                out.ask(WindowAsks::Used);
            }
        }
        out.send(FromWindow::Key(key));
    }

    /// A key for what is on top. Whether it was one that this knows.
    fn own_key(&mut self, top: Top, code: KeyCode, own: bool, now: Instant, out: &mut Out) -> bool {
        let ready = self.is_ready(now);
        match (top, code) {
            (Top::Over, KeyCode::Enter | KeyCode::Esc) => {
                if ready {
                    self.press(Press::Close, own, out);
                }
            }
            (Top::Question, KeyCode::Enter) => {
                let yes = matches!(self.files, Files::Question(Question { yes: true, .. }));
                if ready {
                    self.press(if yes { Press::Yes } else { Press::No }, own, out);
                }
            }
            (Top::Question, KeyCode::Esc) => self.press(Press::No, own, out),
            (Top::Question, KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right) => {
                if let Files::Question(question) = &mut self.files {
                    question.yes = match code {
                        KeyCode::Left => false,
                        KeyCode::Right => true,
                        _ => !question.yes,
                    };
                    question.keyed = true;
                    out.paint = true;
                }
            }
            _ => return false,
        }
        true
    }

    /// Whether what is typed or pasted goes to the part with your keys. It then counts as a key of yours.
    fn is_heard(&mut self, now: Instant) -> bool {
        if self.top == Some(Top::Question) {
            self.settle_anew(now);
        }
        let heard = self.shown.is_some() && !matches!(self.top, Some(Top::Over | Top::Question));
        if heard {
            self.meant = Some(now);
        }
        heard
    }

    fn pointer(&mut self, what: Pointer, (x, y): (i16, i16), own: bool, now: Instant, out: &mut Out) {
        let laid = self.laid().filter(|laid| what != Pointer::Left && laid.area.holds(x, y));
        let button = laid.as_ref().and_then(|laid| laid.button(x, y));
        if self.hover != button {
            self.hover = button;
            out.paint = true;
        }
        let holds = |laid: Option<Laid>| laid.is_some_and(|laid| what != Pointer::Left && laid.area.holds(x, y));
        let on_note = laid.is_none() && holds(self.noted());
        if on_note && what == Pointer::Pressed {
            self.noted = None; // (it has no button: a click anywhere on it will do)
            out.paint = true;
        }
        if laid.is_some() || on_note || (self.top == Some(Top::Question) && holds(self.warning(Lit::default()))) {
            if mem::take(&mut self.inside) {
                // It knows nothing of what lies over its picture, and its button under this must not go off.
                out.send(FromWindow::Pointer { what: Pointer::Left, x, y });
            }
            match what {
                Pointer::Pressed => self.down = Down::Own(button.filter(|_| self.is_ready(now)), own),
                Pointer::Released => {
                    if let Down::Own(Some(down), own_too) = mem::replace(&mut self.down, Down::Nowhere) {
                        if button == Some(down) && self.is_ready(now) {
                            self.press(down, own && own_too, out);
                        }
                    }
                }
                _ => {}
            }
            return;
        }
        let ours = matches!(self.down, Down::Own(..));
        if matches!(what, Pointer::Pressed | Pointer::Released) {
            self.down = Down::Nowhere;
        }
        // The end of a click that began on something of the window's own is nobody's.
        if self.shown.is_none() || self.over.is_some() || (ours && what == Pointer::Released) {
            return;
        }
        if what == Pointer::Left && !self.inside {
            return;
        }
        self.inside = what != Pointer::Left;
        if matches!(what, Pointer::Pressed | Pointer::Released) {
            self.meant = Some(now);
        }
        if what == Pointer::Released {
            out.ask(WindowAsks::Used);
        }
        out.send(FromWindow::Pointer { what, x, y });
    }

    /// One of the window's own buttons was used. `own`: with a mouse or key of this computer. Only that sends a file.
    fn press(&mut self, press: Press, own: bool, out: &mut Out) {
        match press {
            Press::Yes if !own => {
                if let Files::Question(question) = &mut self.files {
                    question.not_so = true;
                }
            }
            Press::Yes => {
                if let Files::Question(Question { id, to, .. }) = mem::take(&mut self.files) {
                    out.ask(WindowAsks::Send { id, chat: to.chat });
                }
            }
            Press::No => self.leave(out),
            Press::Close if self.over.is_some() => out.does.push(Does::End),
            Press::Close => {
                self.warnings.pop_front();
                // The next one, if there is one, has to be seen as well.
                self.unsettle();
            }
        }
        self.hover = None;
        out.paint = true;
    }

    fn top_now(&self) -> Option<Top> {
        if self.over.is_some() {
            Some(Top::Over)
        } else if matches!(self.files, Files::Question(_)) {
            Some(Top::Question)
        } else {
            (self.shown.is_some() && !self.warnings.is_empty()).then_some(Top::Warning)
        }
    }

    /// It is not on the screen as it is now: the time starts once it is.
    fn unsettle(&mut self) {
        (self.settled, self.down, self.hover) = (None, Down::Nowhere, None);
    }

    /// It is on the screen, but the time starts anew.
    fn settle_anew(&mut self, now: Instant) {
        if self.settled.is_some() {
            self.settled = Some(now);
        }
    }

    /// Whether what is on top can be used.
    fn is_ready(&self, now: Instant) -> bool {
        let settled = self.settled.is_some_and(|since| now.saturating_duration_since(since) >= SETTLED);
        settled && self.front && self.top.is_some() && self.can_be_answered()
    }

    #[cfg(all(test, windows))]
    pub fn is_waiting_for_yes(&self) -> bool {
        self.top == Some(Top::Question) && self.is_ready(Instant::now())
    }

    #[cfg(all(test, windows))]
    pub fn has_refused_a_program(&self) -> bool {
        matches!(self.files, Files::Question(Question { not_so: true, .. }))
    }

    /// Whether all of the question fits into the window.
    fn can_be_answered(&self) -> bool {
        self.top != Some(Top::Question) || self.question(Lit::default()).is_some()
    }

    fn question(&self, lit: Lit) -> Option<Laid> {
        let Files::Question(Question { to, name, size, look, not_so, .. }) = &self.files else { return None };
        notes::question(About { who: &to.who, file: name, size: *size, look, not_so: *not_so }, to.place, self.size, lit)
    }

    fn warning(&self, lit: Lit) -> Option<Laid> {
        self.warnings.front().map(|why| notes::note(why, Some(self.warnings.len() - 1), 0, self.size, lit))
    }

    /// Something of no more consequence: under the warning, if there is one.
    fn noted(&self) -> Option<Laid> {
        let (text, _) = self.noted.as_ref().filter(|_| self.shown.is_some() && self.over.is_none())?;
        let under = self.warning(Lit::default()).map_or(0, |laid| laid.area.y.max(0) as u16 + laid.area.height);
        Some(notes::note(text, None, under, self.size, Lit::default()))
    }

    /// What is on top, as it is drawn and clicked.
    fn laid(&self) -> Option<Laid> {
        let mut lit = Lit { ready: self.ready, over: self.hover, keyed: None };
        match self.top? {
            Top::Over => self.over.as_ref().map(|why| notes::over(why, self.size, lit)),
            Top::Question => {
                if let Files::Question(Question { yes, keyed: true, .. }) = self.files {
                    lit.keyed = Some(if yes { Press::Yes } else { Press::No });
                }
                Some(self.question(lit).unwrap_or_else(|| notes::too_small(self.size)))
            }
            Top::Warning => self.warning(lit),
        }
    }
}

/// Ctrl-L and Ctrl-X. (AltGr is Ctrl and Alt at once, and writes letters.)
fn is_urgent(key: &KeyEvent) -> bool {
    let held = key.modifiers.contains(KeyModifiers::CONTROL) && !key.modifiers.contains(KeyModifiers::ALT);
    held && matches!(key.code, KeyCode::Char('l' | 'L' | 'x' | 'X'))
}

/// Typed text in pieces that the other end takes: none is empty, too long, or holds more than letters.
fn type_out(text: &str, out: &mut Out) {
    let mut piece = Zeroizing::new(String::with_capacity(text.len().min(MAX_TYPED)));
    for c in text.chars().filter(|c| !c.is_control()) {
        if piece.len() + c.len_utf8() > MAX_TYPED {
            let next = Zeroizing::new(String::with_capacity(MAX_TYPED));
            out.send(FromWindow::Typed(mem::replace(&mut piece, next)));
        }
        piece.push(c);
    }
    if !piece.is_empty() {
        out.send(FromWindow::Typed(piece));
    }
}

#[cfg(test)]
mod tests;
