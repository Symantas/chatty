// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The terminal as a window: opened once, and handed from the pages to the
//! chat without a flash of the command line in between.

use std::io::{stdout, Write};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError, Weak};
use std::time::{Duration, Instant};

use crossterm::event::{
    DisableBracketedPaste, DisableFocusChange, DisableMouseCapture, EnableBracketedPaste, EnableFocusChange, EnableMouseCapture,
};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, BeginSynchronizedUpdate, Clear, ClearType, EndSynchronizedUpdate, EnterAlternateScreen,
};
use crossterm::{execute, queue};
use ratatui::backend::{Backend, ClearType as Part, CrosstermBackend, WindowSize};
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::{Position, Rect, Size};
use ratatui::{Terminal, TerminalOptions, Viewport};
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
    through: CrosstermBackend<Frame>,
    cursor: Position,
}

impl Drawing {
    fn to(frame: Frame) -> Drawing {
        Drawing { through: CrosstermBackend::new(frame), cursor: Position::ORIGIN }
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

/// What a frame is written to first: memory. A terminal that takes no output must keep nobody waiting.
#[derive(Clone, Default)]
struct Frame(Arc<Mutex<Vec<u8>>>);

impl Frame {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl Write for Frame {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// How the window is drawn. The two buffers in the terminal hold what is on the screen.
struct Canvas {
    terminal: Terminal<Drawing>,
    frame: Frame,
    /// What is on the screen is not what the buffers hold: the next frame begins with an empty one.
    fresh: bool,
}

impl Canvas {
    /// (what is freed is wiped: see `alloc`)
    fn wipe(&mut self) {
        let nothing = TerminalOptions { viewport: Viewport::Fixed(Rect::ZERO) };
        // (this asks the terminal for nothing, so it can't fail; if it did, the buffers are emptied at least)
        match Terminal::with_options(Drawing::to(self.frame.clone()), nothing) {
            Ok(empty) => self.terminal = empty,
            Err(_) => {
                self.terminal.current_buffer_mut().reset();
                self.terminal.swap_buffers();
                self.terminal.current_buffer_mut().reset();
            }
        }
        self.frame.take();
        self.fresh = true;
    }

    /// A frame, as it is to be written.
    fn draw(&mut self, render: impl FnOnce(&mut Buffer)) -> std::io::Result<Vec<u8>> {
        self.frame.take(); // (from one that failed)
        queue!(self.frame, BeginSynchronizedUpdate)?;
        if std::mem::take(&mut self.fresh) {
            // Whatever was there before must not show through.
            self.terminal = Terminal::new(Drawing::to(self.frame.clone()))?;
            queue!(self.frame, Clear(ClearType::All))?;
        }
        self.terminal.draw(|frame| render(frame.buffer_mut()))?;
        queue!(self.frame, EndSynchronizedUpdate)?;
        Ok(self.frame.take())
    }
}

/// The most that is handed to the terminal at once. On Windows a part of this size can stay in the system's
/// buffers in this process, while the terminal takes nothing.
const PART: usize = if cfg!(windows) { 256 } else { 1024 };

/// What is being written, by a thread of its own: only that one waits for the terminal.
struct Output {
    left: Mutex<Left>,
    changed: Condvar,
    /// The part that the terminal is being given. It can be wiped while the thread waits for that.
    part: [AtomicU8; PART],
}

#[derive(Default)]
struct Left {
    bytes: Vec<u8>,
    /// How much of them was written, or is being.
    at: usize,
    /// The thread is writing a part.
    busy: bool,
    /// Somebody wants to know when all is written.
    asked: bool,
    failed: Option<std::io::Error>,
    closed: bool,
}

impl Left {
    fn done(&self) -> bool {
        !self.busy && self.at == self.bytes.len()
    }
}

impl Output {
    /// `write` hands a part to the terminal, and `ready` is called once all is written, if that was asked.
    fn start(
        write: impl Fn(&[AtomicU8]) -> std::io::Result<()> + Send + 'static,
        ready: impl Fn() + Send + 'static,
    ) -> std::io::Result<Arc<Output>> {
        let output = Arc::new(Output { left: Mutex::default(), changed: Condvar::new(), part: [const { AtomicU8::new(0) }; PART] });
        let own = output.clone();
        std::thread::Builder::new().name("chatty-screen".into()).spawn(move || own.run(write, ready))?;
        Ok(output)
    }

    fn left(&self) -> MutexGuard<'_, Left> {
        self.left.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn run(&self, write: impl Fn(&[AtomicU8]) -> std::io::Result<()>, ready: impl Fn()) {
        let mut left = self.left();
        loop {
            if left.closed {
                return;
            }
            if left.at == left.bytes.len() {
                (left.bytes, left.at) = (Vec::new(), 0);
                left = self.changed.wait(left).unwrap_or_else(|e| e.into_inner());
                continue;
            }
            let rest = &left.bytes[left.at..];
            // (no character in two parts: Windows wants whole ones)
            let whole = |at: &usize| rest.get(*at).is_none_or(|byte| byte & 0xc0 != 0x80);
            let size = (1..=PART.min(rest.len())).rev().find(whole).unwrap_or(PART.min(rest.len()));
            self.part.iter().zip(&rest[..size]).for_each(|(to, byte)| to.store(*byte, Ordering::Relaxed));
            left.at += size;
            left.busy = true;
            drop(left);
            let written = write(&self.part[..size]);
            left = self.left();
            self.wipe_part();
            left.busy = false;
            if let Err(e) = written {
                (left.bytes, left.at, left.failed) = (Vec::new(), 0, Some(e));
            }
            if left.done() {
                self.changed.notify_all();
                if std::mem::take(&mut left.asked) {
                    drop(left);
                    ready();
                    left = self.left();
                }
            }
        }
    }

    fn wipe_part(&self) {
        self.part.iter().for_each(|byte| byte.store(0, Ordering::Relaxed));
    }

    /// What is not written yet goes, and never will be: also what the terminal is being given just now.
    fn wipe(&self, left: &mut Left) {
        (left.bytes, left.at) = (Vec::new(), 0);
        self.wipe_part();
    }

    /// Whether all is written. If not, `ready` tells when it is.
    fn written(&self) -> std::io::Result<bool> {
        let mut left = self.left();
        if let Some(e) = left.failed.take() {
            return Err(e);
        }
        left.asked = !left.done();
        Ok(!left.asked)
    }

    /// Write this, after all before it was written.
    fn put(&self, bytes: Vec<u8>) {
        let mut left = self.left();
        (left.bytes, left.at) = (bytes, 0);
        self.changed.notify_all();
    }

    /// Wait until all is written, or for that long.
    fn wait(&self, within: Option<Duration>) -> std::io::Result<()> {
        let left = self.left();
        let mut left = match within {
            None => self.changed.wait_while(left, |left| !left.done()).unwrap_or_else(|e| e.into_inner()),
            Some(within) => self.changed.wait_timeout_while(left, within, |left| !left.done()).unwrap_or_else(|e| e.into_inner()).0,
        };
        left.failed.take().map_or(Ok(()), Err)
    }

    fn close(&self) {
        let mut left = self.left();
        self.wipe(&mut left);
        left.closed = true;
        self.changed.notify_all();
    }
}

/// Hand this to the terminal, past the buffer of the standard library, which is never wiped.
#[cfg(unix)]
fn write_part(part: &[AtomicU8]) -> std::io::Result<()> {
    let mut at = 0;
    while at < part.len() {
        let rest = &part[at..];
        // SAFETY: `rest` is that many bytes, which live until the call is over. They are atomic, so another thread may
        // write zeros there meanwhile. The kernel only reads them.
        #[allow(unsafe_code)]
        let written = unsafe { libc::write(libc::STDOUT_FILENO, rest.as_ptr().cast(), rest.len()) };
        match usize::try_from(written) {
            Ok(written) => at += written,
            Err(_) => match std::io::Error::last_os_error() {
                e if e.kind() == std::io::ErrorKind::Interrupted => {}
                // (whoever started Chatty can have it so)
                e if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(10)),
                e => return Err(e),
            },
        }
    }
    Ok(())
}

/// Windows' terminals take text through the standard library only, which has it in two buffers on the way. The next parts
/// go over it there.
#[cfg(not(unix))]
fn write_part(part: &[AtomicU8]) -> std::io::Result<()> {
    let mut bytes = zeroize::Zeroizing::new([0u8; PART]);
    bytes.iter_mut().zip(part).for_each(|(to, byte)| *to = byte.load(Ordering::Relaxed));
    let mut out = stdout().lock();
    out.write_all(&bytes[..part.len()])?;
    out.flush()
}

/// The window that is open, for [`wipe`].
static OPEN: Mutex<Weak<(Mutex<Canvas>, Arc<Output>)>> = Mutex::new(Weak::new());

/// Wipe what the window has drawn from memory, for a process that is about to end. It writes nothing to the terminal, and
/// waits only until `deadline` for a frame that is being drawn, never for the terminal. False if that took longer.
pub fn wipe(deadline: Instant) -> bool {
    let Some(open) = try_until(&OPEN, deadline).map(|open| open.upgrade()) else { return false };
    let Some(open) = open else { return true }; // there is no window
                                                // (first the frame, or it would be written after)
    let drawn = try_until(&open.0, deadline).map(|mut canvas| canvas.wipe()).is_some();
    let written = try_until(&open.1.left, deadline).map(|mut left| open.1.wipe(&mut left)).is_some();
    drawn && written
}

/// Take a lock that another thread, or this one, may hold: give up at `deadline`.
pub(crate) fn try_until<T>(mutex: &Mutex<T>, deadline: Instant) -> Option<MutexGuard<'_, T>> {
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) if Instant::now() >= deadline => return None,
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
}

pub struct Window {
    open: Arc<(Mutex<Canvas>, Arc<Output>)>,
    mouse: bool,
}

impl Window {
    /// Take the whole terminal (it is given back on a panic too).
    /// `ready` is called once the terminal has taken what [`Window::try_draw`] or [`Window::written`] had to wait for.
    pub fn open(ready: impl Fn() + Send + 'static) -> std::io::Result<Window> {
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
        let frame = Frame::default();
        let terminal = Terminal::new(Drawing::to(frame.clone()))?;
        let open = Arc::new((Mutex::new(Canvas { terminal, frame, fresh: true }), Output::start(write_part, ready)?));
        *OPEN.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(&open);
        // Many terminals say when you go to another window, and when you are back.
        let _ = execute!(stdout(), EnableBracketedPaste, EnableFocusChange);
        let mut window = Window { open, mouse: false };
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

    fn canvas(&self) -> MutexGuard<'_, Canvas> {
        self.open.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What was drawn goes from memory at once, also what the terminal has not taken yet, and from the screen with the next
    /// frame.
    pub fn forget(&mut self) {
        self.canvas().wipe();
        let output = &self.open.1;
        output.wipe(&mut output.left());
    }

    /// Draw a frame, and wait until the terminal has it; it shows it all at once, if it can.
    pub fn draw(&mut self, render: impl FnOnce(&mut Buffer)) -> std::io::Result<()> {
        self.open.1.wait(None)?;
        self.try_draw(render)?;
        self.open.1.wait(None)
    }

    /// Draw a frame, and wait for nobody. False if the terminal has not taken the one before yet: then nothing is drawn.
    pub fn try_draw(&mut self, render: impl FnOnce(&mut Buffer)) -> std::io::Result<bool> {
        if !self.open.1.written()? {
            return Ok(false);
        }
        let frame = self.canvas().draw(render)?;
        self.open.1.put(frame);
        Ok(true)
    }

    /// Whether the terminal has taken all that was drawn.
    pub fn written(&self) -> std::io::Result<bool> {
        self.open.1.written()
    }

    /// Close it. `keep`: another window follows at once, so what is shown stays until then.
    pub fn close(mut self, keep: bool) {
        let _ = self.open.1.wait(Some(CLOSES_WITHIN));
        self.open.1.close();
        self.mouse(false);
        let _ = execute!(stdout(), DisableFocusChange, DisableBracketedPaste);
        KEPT.store(keep, Ordering::SeqCst);
        if !keep {
            ratatui::restore();
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        self.open.1.close();
    }
}

/// How long a window that closes waits for the terminal to take its last frame.
const CLOSES_WITHIN: Duration = Duration::from_secs(1);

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

    /// A terminal that takes `takes` parts, and then nothing until it is told to go on.
    fn slow(takes: usize) -> (Arc<Output>, std::sync::mpsc::Receiver<Vec<u8>>, std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>) {
        let ((shows, shown), (go_on, waits), (tell, told)) =
            (std::sync::mpsc::channel(), std::sync::mpsc::channel(), std::sync::mpsc::channel());
        let taken = std::cell::Cell::new(0);
        let write = move |part: &[AtomicU8]| {
            taken.set(taken.get() + 1);
            shows.send(part.iter().map(|byte| byte.load(Ordering::Relaxed)).collect()).unwrap();
            if taken.get() > takes {
                let _ = waits.recv();
            }
            Ok(())
        };
        (
            Output::start(write, move || {
                let _ = tell.send(());
            })
            .unwrap(),
            shown,
            go_on,
            told,
        )
    }

    #[test]
    fn a_frame_is_written_whole_and_in_order() {
        let (output, shown, _go_on, told) = slow(usize::MAX);
        let frame = "x€😀".repeat(PART);
        output.put(frame.clone().into_bytes());
        output.wait(None).unwrap();
        let parts: Vec<Vec<u8>> = shown.try_iter().collect();
        assert!(parts.len() > 7 && parts.iter().all(|part| part.len() <= PART && std::str::from_utf8(part).is_ok()));
        assert_eq!(parts.concat(), frame.as_bytes());
        assert!(output.written().unwrap() && told.try_recv().is_err(), "nobody asked");
        output.close();
    }

    #[test]
    fn a_terminal_that_takes_nothing_keeps_neither_the_window_nor_its_text() {
        let within = Duration::from_secs(10);
        let (output, shown, go_on, told) = slow(1);
        output.put(vec![b'x'; 3 * PART]);
        for _ in 0..2 {
            assert_eq!(shown.recv_timeout(within).unwrap(), [b'x'; PART]);
        }
        // It holds the second part now.
        assert!(!output.written().unwrap());
        output.wipe(&mut output.left());
        assert!(output.left().bytes.is_empty() && output.part.iter().all(|byte| byte.load(Ordering::Relaxed) == 0));
        assert!(!output.written().unwrap(), "it still waits");
        go_on.send(()).unwrap();
        told.recv_timeout(within).expect("told once it goes on");
        assert!(output.written().unwrap());
        assert!(shown.try_recv().is_err(), "the third part is never written");
        output.close();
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
