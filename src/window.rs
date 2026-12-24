// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The terminal as a window: opened once, and handed from the pages to the
//! chat without a flash of the command line in between.

use std::io::{stdout, Stdout};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crossterm::event::{
    DisableBracketedPaste, DisableFocusChange, DisableMouseCapture, EnableBracketedPaste, EnableFocusChange, EnableMouseCapture,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, BeginSynchronizedUpdate, Clear, ClearType, EndSynchronizedUpdate, EnterAlternateScreen,
};
use ratatui::backend::{Backend, ClearType as Part, CrosstermBackend, WindowSize};
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::{Position, Size};
use ratatui::Terminal;
use secret_input::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::rings::Moving;

/// The terminal is ours still, for the next window to take over.
static KEPT: AtomicBool = AtomicBool::new(false);

/// What a window shows as it makes way for the next, which goes on from there.
pub struct Last {
    pub shown: Buffer,
    /// Its rings, and the column their space starts at.
    pub rings: Moving,
    pub left: u16,
}

static LAST: Mutex<Option<Last>> = Mutex::new(None);

/// Leave this for the window that follows.
pub fn leave(last: Last) {
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(last);
}

/// What the window before this one left, once.
pub fn left() -> Option<Last> {
    LAST.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Draws through crossterm, and never reads: whoever asks a terminal where its cursor is has to
/// read the answer, and with it the keys that came before. Only `secret_input` reads those.
struct Drawing {
    through: CrosstermBackend<Stdout>,
    cursor: Position,
}

impl Drawing {
    fn new() -> std::io::Result<Terminal<Drawing>> {
        Terminal::new(Drawing { through: CrosstermBackend::new(stdout()), cursor: Position::ORIGIN })
    }
}

impl Backend for Drawing {
    type Error = std::io::Error;

    fn draw<'a, I: Iterator<Item = (u16, u16, &'a Cell)>>(&mut self, content: I) -> std::io::Result<()> {
        self.through.draw(content)
    }

    fn hide_cursor(&mut self) -> std::io::Result<()> {
        self.through.hide_cursor()
    }

    fn show_cursor(&mut self) -> std::io::Result<()> {
        self.through.show_cursor()
    }

    /// Where it was last put.
    fn get_cursor_position(&mut self) -> std::io::Result<Position> {
        Ok(self.cursor)
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> std::io::Result<()> {
        self.cursor = position.into();
        self.through.set_cursor_position(self.cursor)
    }

    fn clear(&mut self) -> std::io::Result<()> {
        self.through.clear()
    }

    fn clear_region(&mut self, part: Part) -> std::io::Result<()> {
        self.through.clear_region(part)
    }

    fn size(&self) -> std::io::Result<Size> {
        self.through.size()
    }

    fn window_size(&mut self) -> std::io::Result<WindowSize> {
        self.through.window_size()
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Backend::flush(&mut self.through)
    }
}

pub struct Window {
    terminal: Terminal<Drawing>,
    mouse: bool,
    fresh: bool,
    forget: bool,
}

impl Window {
    /// Take the whole terminal (it is given back on a panic too).
    pub fn open() -> std::io::Result<Window> {
        if !KEPT.swap(false, Ordering::SeqCst) {
            let hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let _ = execute!(stdout(), DisableMouseCapture, DisableFocusChange, DisableBracketedPaste);
                ratatui::restore();
                hook(info);
            }));
            enable_raw_mode()?;
            execute!(stdout(), EnterAlternateScreen)?;
        }
        let terminal = Drawing::new()?;
        // Many terminals say when you go to another window, and when you are back.
        let _ = execute!(stdout(), EnableBracketedPaste, EnableFocusChange);
        let mut window = Window { terminal, mouse: false, fresh: true, forget: false };
        window.mouse(true);
        Ok(window)
    }

    /// Hear the mouse, or leave it to the terminal, to select text with.
    pub fn mouse(&mut self, on: bool) {
        if self.mouse != on {
            self.mouse = on;
            let _ = if on { execute!(stdout(), EnableMouseCapture) } else { execute!(stdout(), DisableMouseCapture) };
        }
    }

    /// With the next frame, what was drawn before it goes from the screen and from memory:
    /// the terminal's buffers are freed, which wipes them (see `alloc`).
    pub fn forget(&mut self) {
        self.forget = true;
    }

    /// Draw a frame; the terminal shows it all at once, if it can.
    pub fn draw(&mut self, render: impl FnOnce(&mut Buffer)) -> std::io::Result<()> {
        let _ = execute!(stdout(), BeginSynchronizedUpdate);
        let mut result = Ok(());
        if std::mem::take(&mut self.forget) {
            result = Drawing::new().map(|terminal| self.terminal = terminal);
            result = result.and_then(|()| execute!(stdout(), Clear(ClearType::All)));
        }
        if std::mem::take(&mut self.fresh) {
            result = result.and_then(|()| self.terminal.clear()); // whatever was there before must not show through
        }
        let result = result.and_then(|()| self.terminal.draw(|frame| render(frame.buffer_mut())).map(|_| ()));
        let _ = execute!(stdout(), EndSynchronizedUpdate);
        result
    }

    /// Close it. `keep`: another window follows at once, so what is shown stays until then.
    pub fn close(mut self, keep: bool) {
        self.mouse(false);
        let _ = execute!(stdout(), DisableFocusChange, DisableBracketedPaste);
        KEPT.store(keep, Ordering::SeqCst);
        if !keep {
            ratatui::restore();
        }
    }
}

/// Give the terminal back if a window kept it: before anything is printed.
pub fn release() {
    left();
    if KEPT.swap(false, Ordering::SeqCst) {
        ratatui::restore();
    }
}

/// How long it must be quiet before an answer counts: longer than a paste stops
/// between two parts of it, or the second half of a double click takes.
pub const QUIET: Duration = Duration::from_millis(500);

/// A question on the screen. Only what you do once you could read it answers
/// it: a paste reaches some programs as single keys, so an invite code from
/// someone else could bring its own "yes" along.
#[derive(Clone, Copy, Debug, Default)]
pub struct Question(Option<Instant>);

impl Question {
    /// It is asked now.
    pub fn asked() -> Question {
        Question(Some(Instant::now()))
    }

    /// Whether a key comes too soon to be an answer. If so, the wait starts again: more may follow.
    pub fn too_soon(&mut self) -> bool {
        self.0 = self.0.filter(|at| at.elapsed() < QUIET).map(|_| Instant::now());
        self.0.is_some()
    }

    /// Whether a click comes too soon: it was meant for what was there before.
    pub fn click_too_soon(&self) -> bool {
        self.0.is_some_and(|at| at.elapsed() < QUIET)
    }

    /// Some time later.
    #[cfg(test)]
    pub fn later(&mut self) {
        self.0 = None;
    }
}

/// The same for a question in plain text, before it is asked: wait until it is
/// quiet at the terminal, and forget what was typed or pasted until then.
/// False: that was Ctrl-C.
pub fn quiet() -> bool {
    if enable_raw_mode().is_err() {
        return true;
    }
    let mut stopped = false;
    while !stopped && secret_input::poll(QUIET).unwrap_or(false) {
        match secret_input::read() {
            Ok(Event::Key(key)) => stopped = key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let _ = disable_raw_mode();
    !stopped
}

/// What happens next, within `wait`: nothing, or all that comes at once with it. (Something pasted
/// comes in many events on some systems: `gather` makes one of them.)
pub fn next_events(wait: Duration) -> std::io::Result<Vec<Event>> {
    let mut events = Vec::new();
    while secret_input::poll(if events.is_empty() { wait } else { Duration::from_millis(u64::from(events.len() > 3) * 5) })? {
        events.push(secret_input::read()?);
        if events.len() >= 8192 {
            break;
        }
    }
    Ok(events)
}

/// The character, if AltGr typed it: many keyboards need it for @, and some even
/// for digits. Windows says Control and Alt are down then, but it is text, and no
/// shortcut. (Not a letter from a to z: where AltGr types nothing, Windows names the key.)
pub fn alt_gr(key: &KeyEvent) -> Option<char> {
    match key.code {
        KeyCode::Char(c) if key.modifiers.contains(ALT_GR) && !c.is_ascii_alphabetic() => Some(c),
        _ => None,
    }
}

const ALT_GR: KeyModifiers = KeyModifiers::CONTROL.union(KeyModifiers::ALT);

/// What a key types, if it types anything.
fn text_of(key: &KeyEvent) -> Option<char> {
    match key.code {
        KeyCode::Char(c) if key.modifiers.difference(KeyModifiers::SHIFT).is_empty() || key.modifiers.contains(ALT_GR) => Some(c),
        KeyCode::Enter => Some('\n'),
        KeyCode::Tab => Some('\t'),
        _ => None,
    }
}

/// Keys that came at once, sooner than anyone types, are something pasted: on
/// Windows the terminal passes it on key by key. All of them are: Enter and Tab
/// are text in it, and other keys do nothing. Only an Enter at its end stays one.
/// And what AltGr typed is a character like any other from here on.
pub fn gather(mut events: Vec<Event>) -> Vec<Event> {
    const PASTED: usize = 8;
    events.retain(|event| !matches!(event, Event::Key(KeyEvent { kind: KeyEventKind::Release, .. })));
    for event in &mut events {
        if let Event::Key(key) = event {
            if alt_gr(key).is_some() {
                key.modifiers.remove(ALT_GR);
            }
        }
    }
    let keys = || events.iter().filter_map(|event| if let Event::Key(key) = event { Some(key) } else { None });
    let mut text: String = keys().filter_map(text_of).collect();
    text.truncate(text.trim_end_matches('\n').len());
    if text.chars().count() < PASTED {
        return events;
    }
    let ends = keys().all(|key| text_of(key).is_some()).then(|| keys().next_back().filter(|key| key.code == KeyCode::Enter).cloned());
    let mut gathered: Vec<Event> = events.iter().filter(|event| !matches!(event, Event::Key(_))).cloned().collect();
    gathered.push(Event::Paste(text.into()));
    gathered.extend(ends.flatten().map(Event::Key));
    gathered
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(text: &str) -> Vec<Event> {
        let code = |c| match c {
            '\n' => KeyCode::Enter,
            '\t' => KeyCode::Tab,
            c => KeyCode::Char(c),
        };
        text.chars()
            .flat_map(|c| {
                let press = KeyEvent::new(code(c), KeyModifiers::NONE);
                [Event::Key(press), Event::Key(KeyEvent { kind: KeyEventKind::Release, ..press })]
            })
            .collect()
    }

    #[test]
    fn what_windows_passes_on_key_by_key_is_a_paste_again() {
        let enter = Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(gather(keys("chatty2.\nabc")), [Event::Paste("chatty2.\nabc".into())]);
        assert_eq!(gather(keys("a passphrase\n")), [Event::Paste("a passphrase".into()), enter.clone()]);
        // typed: a few at a time
        let typed = gather(keys("ok\n"));
        assert!(typed.len() == 3 && typed[2] == enter);
        assert!(gather(vec![]).is_empty());
    }

    #[test]
    fn what_alt_gr_types_is_text() {
        let key = |c, modifiers| Event::Key(KeyEvent::new(KeyCode::Char(c), modifiers));
        for c in ['@', '€', '2', 'ą'] {
            assert_eq!(gather(vec![key(c, ALT_GR)]), [key(c, KeyModifiers::NONE)]);
        }
        // Shortcuts stay what they are, and so does a key where AltGr types nothing.
        for shortcut in [key('c', KeyModifiers::CONTROL), key('2', KeyModifiers::CONTROL), key('n', KeyModifiers::ALT), key('c', ALT_GR)] {
            assert_eq!(gather(vec![shortcut.clone()]), [shortcut]);
        }
    }

    #[test]
    fn no_key_gets_out_of_a_paste() {
        let enter = Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(gather(keys("chatty2.code\t\n")), [Event::Paste("chatty2.code\t".into()), enter]);
        assert_eq!(gather(keys("/to m\t\nhi\n"))[0], Event::Paste("/to m\t\nhi".into()), "short pieces, but all at once");
        // Not even the last Enter, if other keys were among them: what is in the box is not what was meant.
        let other = |code| vec![Event::Key(KeyEvent::new(code, KeyModifiers::NONE))];
        for code in [KeyCode::Up, KeyCode::Esc, KeyCode::Backspace] {
            assert_eq!(gather([keys("abcdefgh"), other(code), keys("yes\n")].concat()), [Event::Paste("abcdefghyes".into())]);
        }
        // What is no key is not lost.
        assert_eq!(
            gather([keys("abcd"), vec![Event::FocusLost], keys("efgh")].concat()),
            [Event::FocusLost, Event::Paste("abcdefgh".into())]
        );
    }

    #[test]
    fn a_question_is_answered_only_once_it_was_quiet() {
        let mut question = Question::asked();
        assert!(question.too_soon() && question.click_too_soon());
        // Every key that comes too soon starts the wait again...
        question.0 = Some(Instant::now() - QUIET * 3 / 4);
        assert!(question.too_soon() && question.0.unwrap().elapsed() < QUIET / 2);
        // ...and after it, you can type as quickly as you like.
        question.0 = Some(Instant::now() - QUIET);
        assert!(!question.click_too_soon() && !question.too_soon() && !question.too_soon());
        assert!(!Question::default().too_soon());
    }
}
