// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the chat looks like: lines with styles, and the screens that show them.
//!
//! Chatty's own formatting (times, names, notices) says how each part of a line
//! looks; what a friend sent is only ever plain text inside it, and has already
//! been checked to be printable (see `protocol::check_text`). So a message can
//! neither colour itself nor move the cursor. As a second line of defence,
//! every screen also replaces whatever is not printable (except Chatty's own
//! line breaks) as it writes a line out: a check missed somewhere upstream
//! still cannot reach the terminal.
//!
//! `PlainScreen` prints plain lines and reads plain lines: for pipes, scripts
//! and tests. `SimpleScreen` is the simple screen for a person at a terminal
//! (`chatty chat --simple`): a line editor keeps the line being typed at the
//! bottom, draws incoming lines above it (so they never break into what you
//! type), and shows them in colour. The full-screen app, with a list of chats,
//! is in `app`.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io::{IsTerminal, Write};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use secret_input::{Did, Editor, Event};
use tokio::sync::{mpsc, oneshot};
use unicode_width::UnicodeWidthChar;
use zeroize::Zeroizing;

use crate::app::{Came, Wish};
use crate::look::{columns, wrap_words};
use crate::protocol::{is_blank, shown};

/// `text` as it may be written to a terminal: escape sequences, other control
/// and format characters (such as right-to-left overrides) become U+FFFD.
/// Characters that look like nothing become the space they look like (so they
/// cannot push what follows to the start of a row, where it would look like
/// someone else's line). Line breaks stay: only Chatty's own texts have them, as the checks upstream
/// refuse them in anything a friend, a relay or a router sends.
pub fn displayable(text: &str) -> std::borrow::Cow<'_, str> {
    let as_shown = |(c, fine): (char, bool)| match c {
        '\n' => c,
        c if is_blank(c) => ' ',
        c if fine => c,
        _ => char::REPLACEMENT_CHARACTER,
    };
    if shown(text).all(|(c, fine)| as_shown((c, fine)) == c) {
        return std::borrow::Cow::Borrowed(text);
    }
    shown(text).map(as_shown).collect::<String>().into()
}

/// The most spaces in a row that a friend's words keep: more of them only push what follows elsewhere.
const WIDEST_GAP: usize = 3;

/// `text` without its wide gaps.
pub fn close_gaps(text: &str) -> String {
    let mut spaces = 0;
    let fits = |c: &char| {
        spaces = if *c == ' ' { spaces + 1 } else { 0 };
        spaces <= WIDEST_GAP
    };
    text.chars().filter(fits).collect()
}

/// `text` in rows of at most `width` columns. Those that go on with a line are set in,
/// so that nothing in it can look like a line of its own.
pub fn hang(text: &str, width: usize) -> Vec<String> {
    let inner = width.saturating_sub(HANG.len()).max(1);
    let one = |line| {
        let rows = if columns(line) <= width { vec![line.trim_end().to_owned()] } else { wrap_words(line, inner) };
        rows.into_iter().enumerate().map(|(n, row)| if n == 0 { row } else { format!("{HANG}{row}") }).collect::<Vec<_>>()
    };
    text.split('\n').flat_map(one).collect()
}

const HANG: &str = "  ";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How a part of a line looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Style {
    Plain,
    Time,
    Sender,
    Group,
    Notice,
    Warning,
    /// What Chatty says of a file that a friend sent: never looks like their words.
    File,
    /// What you type, and so your sent lines.
    Own,
}

impl Style {
    const ALL: [Style; 8] =
        [Style::Plain, Style::Time, Style::Sender, Style::Group, Style::Notice, Style::Warning, Style::File, Style::Own];

    /// The terminal's escape sequence for it (only Chatty's own text is ever styled).
    pub fn ansi(self) -> &'static str {
        match self {
            Style::Plain => "",
            Style::Time => "\x1b[90m",
            Style::Sender => "\x1b[1;36m",
            Style::Group => "\x1b[35m",
            Style::Notice => "\x1b[33m",
            Style::Warning => "\x1b[1;31m",
            Style::File => "\x1b[3;33m",
            Style::Own => "\x1b[32m",
        }
    }
}

/// The prompt of a yes-or-no question (the app offers the two answers).
pub const YES_OR_NO: &str = "yes or no> ";

/// Which chat a line belongs to: a contact's name, or `#` and a group's
/// (usernames have no `#`, so a group never takes a contact's place).
pub fn chat_key(name: &str, group: bool) -> String {
    if group {
        format!("#{name}")
    } else {
        name.to_owned()
    }
}

/// A line of output: the style of each part. Its text (Display) is what plain screens print.
///
/// `chat` is the chat it belongs to (see `chat_key`; None: wherever you are
/// looking), and `incoming` says that someone else wrote it, so the app
/// counts it as unread until you open that chat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub parts: Vec<(Style, String)>,
    pub chat: Option<String>,
    pub incoming: bool,
}

impl Line {
    pub fn new(parts: Vec<(Style, String)>) -> Line {
        Line { parts, chat: None, incoming: false }
    }

    pub fn plain(text: impl Into<String>) -> Line {
        Line::new(vec![(Style::Plain, text.into())])
    }

    pub fn in_chat(mut self, chat: String, incoming: bool) -> Line {
        self.chat = Some(chat);
        self.incoming = incoming;
        self
    }

    pub fn text(&self) -> String {
        self.parts.iter().map(|(_, text)| text.as_str()).collect()
    }

    /// Its parts as bytes, to be encrypted: the style, the length and the text of each.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(self.parts.iter().map(|(_, text)| 5 + text.len()).sum()));
        for (style, text) in &self.parts {
            bytes.push(*style as u8);
            // (nothing here comes near 4 GB)
            bytes.extend_from_slice(&u32::try_from(text.len()).unwrap_or(u32::MAX).to_be_bytes());
            bytes.extend_from_slice(text.as_bytes());
        }
        bytes
    }

    /// The parts that [`Line::to_bytes`] wrote. Which chat it belongs to is not in them.
    pub fn from_bytes(mut bytes: &[u8]) -> Option<Line> {
        let mut parts = Vec::new();
        while let Some((style, rest)) = bytes.split_first() {
            let style = Style::ALL.into_iter().find(|known| *known as u8 == *style)?;
            let (length, rest) = rest.split_first_chunk()?;
            let (text, rest) = rest.split_at_checked(usize::try_from(u32::from_be_bytes(*length)).ok()?)?;
            parts.push((style, std::str::from_utf8(text).ok()?.to_owned()));
            bytes = rest;
        }
        Some(Line::new(parts))
    }

    /// The line with its styles, as escape sequences for a terminal.
    pub fn ansi(&self) -> String {
        let mut out = String::new();
        for (style, text) in &self.parts {
            if *style == Style::Plain {
                out.push_str(&displayable(text));
            } else {
                out.push_str(style.ansi());
                out.push_str(&displayable(text));
                out.push_str("\x1b[0m");
            }
        }
        out
    }

    /// The line for a terminal `width` columns wide, with its styles or without. What a friend
    /// had a hand in is broken into rows here, not by the terminal: the rows after the first
    /// are set in, so that none of them can look like a line of somebody else's.
    pub fn in_rows(&self, width: usize, styled: bool) -> String {
        let plain = || if styled { self.ansi() } else { self.to_string() };
        let theirs = self.is_theirs();
        let (Some(((style, text), before)), true) = (self.parts.split_last(), self.has_rows()) else { return plain() };
        let paint = |style: Style, text: &str| {
            let text = displayable(text);
            if styled && style != Style::Plain {
                format!("{}{text}\x1b[0m", style.ansi())
            } else {
                text.into_owned()
            }
        };
        // (without what makes an emoji of a sign: it is wider then, on some terminals)
        let text: String =
            displayable(text).chars().filter(|c| !matches!(c, '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')).collect();
        let text = if theirs { close_gaps(&text) } else { text };
        let head: String = before.iter().map(|(_, text)| displayable(text)).collect();
        let mut out: String = before.iter().map(|(style, text)| paint(*style, text)).collect();
        let rows = hang(&format!("{head}{text}"), width);
        let rows = match rows[0].strip_prefix(&head) {
            Some(first) => std::iter::once(first.to_owned()).chain(rows[1..].iter().cloned()).collect(),
            // No room for a word beside the name.
            None => std::iter::once(String::new())
                .chain(wrap_words(&text, width.saturating_sub(HANG.len())).into_iter().map(|row| format!("{HANG}{row}")))
                .collect::<Vec<_>>(),
        };
        out.push_str(&rows.iter().map(|row| paint(*style, row)).collect::<Vec<_>>().join("\n"));
        out
    }

    fn is_theirs(&self) -> bool {
        self.parts.iter().any(|(style, _)| *style == Style::Sender)
    }

    /// Whether [`Line::in_rows`] breaks it: a friend wrote it, or it may name something of theirs.
    fn has_rows(&self) -> bool {
        self.is_theirs() || self.parts.first().is_some_and(|(style, _)| matches!(style, Style::Warning | Style::Notice))
    }

    pub fn is_warning(&self) -> bool {
        self.parts.first().is_some_and(|(style, _)| *style == Style::Warning)
    }
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (_, text) in &self.parts {
            f.write_str(&displayable(text))?;
        }
        Ok(())
    }
}

impl From<String> for Line {
    fn from(text: String) -> Line {
        Line::plain(text)
    }
}

impl From<&str> for Line {
    fn from(text: &str) -> Line {
        Line::plain(text)
    }
}

/// Status information, or a security warning (Chatty's own texts start those with WARNING).
pub fn notice(text: &str) -> Line {
    let style = if text.starts_with("WARNING") { Style::Warning } else { Style::Notice };
    Line::new(vec![(style, format!("* {text}"))])
}

/// What to forget at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Clear {
    /// One chat (see `chat_key`; None: Home).
    Chat(Option<String>),
    All,
}

/// Where the chat is shown and typed.
pub trait Screen: Send + Sync {
    /// Show one line (in colour, where the screen can).
    fn show(&self, line: Line);

    /// The next line typed, or None when the user is done (end of input).
    fn read_line(&self, prompt: String) -> BoxFuture<'_, Option<String>>;

    /// What you want next: a line, or in Chatty's own window what a button does. None when you are done.
    fn next_wish(&self, prompt: String) -> BoxFuture<'_, Option<Wish>> {
        Box::pin(async move { self.read_line(prompt).await.map(Wish::Line) })
    }

    /// What came of the act with this number.
    fn came(&self, _number: u32, _came: Came) {}

    /// Wait until the message with this number may be sent: not while Chatty is locked. False if there is none any more.
    fn ready(&self, _number: u32) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }

    /// Its text, encrypted here until now. None while Chatty is locked, and if there is none any more.
    fn message(&self, _number: u32) -> Option<Zeroizing<String>> {
        None
    }

    /// The next yes-or-no prompt answers `question` (a screen that offers
    /// the answers shows it with them). Told directly, not guessed from the
    /// last notice: a notice from the network can arrive in between.
    fn asking(&self, _question: &str) {}

    /// Hide the chats until your passphrase is typed, and say `why`; false if this screen can't.
    fn lock(&self, _why: &str) -> bool {
        false
    }

    /// Ask for your passphrase, saying `why`, until `check` accepts one. False if you would rather not, or
    /// Chatty locked meanwhile. None if this screen can't ask that.
    fn passphrase_for(&self, _why: String, _check: crate::app::Check) -> BoxFuture<'_, Option<bool>> {
        Box::pin(async { None })
    }

    /// Forget what was said; false if this screen can't: what is printed stays printed.
    fn clear(&self, _what: Clear) -> bool {
        false
    }

    /// The relay hung up: the notice saying so has been shown. A screen that
    /// would hide it when it closes waits here until you have read it.
    fn connection_lost(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// The chat is over: give the terminal back.
    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// The longest line accepted from standard input, in bytes: far more than a message may have.
const MAX_LINE: usize = 1 << 20;

/// Lines from standard input, read in a thread of their own (so they never
/// block the chat); the channel ends at the end of input, or at unreadable input.
pub fn stdin_lines() -> mpsc::UnboundedReceiver<String> {
    let (sender, receiver) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        // (an error, such as a line that is not UTF-8: end as at EOF, not hang)
        while let Ok(Some(line)) = secret_input::read_line(MAX_LINE) {
            if sender.send(line.to_string()).is_err() {
                return;
            }
        }
    });
    receiver
}

/// Plain lines in and out, exactly as typed and printed: no prompt, no colours.
#[derive(Default)]
pub struct PlainScreen {
    lines: tokio::sync::Mutex<Option<mpsc::UnboundedReceiver<String>>>,
}

impl Screen for PlainScreen {
    fn show(&self, line: Line) {
        let mut out = std::io::stdout().lock();
        let _ = if out.is_terminal() { writeln!(out, "{}", line.in_rows(room(), false)) } else { writeln!(out, "{line}") };
        let _ = out.flush();
    }

    fn read_line(&self, _prompt: String) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            let mut lines = self.lines.lock().await;
            lines.get_or_insert_with(stdin_lines).recv().await // the end stays the end
        })
    }
}

type Request = (String, oneshot::Sender<Option<String>>);

/// The most characters that a line can have as it is typed.
const MAX_TYPED: usize = 1 << 16;

/// The line at the bottom, as it is typed.
struct Bottom {
    editor: Editor,
    /// While a line is asked for: its prompt, and the row of it that the cursor is on.
    asked: Option<(String, usize)>,
}

impl Bottom {
    /// The line goes from the screen; what comes next is written in its place.
    fn erase(&mut self) -> String {
        match &mut self.asked {
            Some((_, row)) => match std::mem::take(row) {
                0 => "\r\x1b[J".to_owned(),
                up => format!("\x1b[{up}A\r\x1b[J"),
            },
            None => String::new(),
        }
    }

    /// The line, with the cursor where it belongs: at the end of it, if it is `done`.
    fn draw(&mut self, done: bool) -> Zeroizing<String> {
        let Some((prompt, row)) = &mut self.asked else { return Zeroizing::default() };
        let (columns, rows) = crossterm::terminal::size().unwrap_or((80, 24));
        let mut drawn = self.editor.draw(prompt, columns.into(), rows.into(), look);
        let mut text = Zeroizing::new(String::with_capacity(drawn.text.len() + 32));
        text.push_str(&drawn.text);
        if done {
            (drawn.row, *row) = (drawn.last_row, 0);
            text.push_str("\r\n");
            return text;
        }
        if drawn.last_row > drawn.row {
            text.push_str(&format!("\x1b[{}A", drawn.last_row - drawn.row));
        }
        text.push('\r');
        if drawn.column > 0 {
            text.push_str(&format!("\x1b[{}C", drawn.column));
        }
        *row = drawn.row;
        text
    }
}

/// How wide a row can be, without filling it: some terminals begin another one then.
fn room() -> usize {
    crossterm::terminal::size().map_or(80, |(columns, _)| usize::from(columns)).saturating_sub(1).max(10)
}

/// How a typed character is shown, and how many columns it takes.
fn look(c: char) -> (char, usize) {
    match c.width() {
        Some(width) if !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') => (c, width),
        _ => (char::REPLACEMENT_CHARACTER, 1), // it would move the cursor, or turn the text around
    }
}

fn write_out(parts: &[&str]) {
    let mut out = std::io::stdout().lock();
    for part in parts {
        let _ = out.write_all(part.as_bytes());
    }
    let _ = out.flush();
}

/// A prompt at the bottom that shows who you talk to; incoming lines above it.
pub struct SimpleScreen {
    requests: std::sync::mpsc::Sender<Request>,
    bottom: Arc<Mutex<Bottom>>,
}

impl Default for SimpleScreen {
    fn default() -> SimpleScreen {
        #[cfg(windows)]
        let _ = crossterm::ansi_support::supports_ansi(); // (which has the console understand it)
                                                          // In-memory history only (the up arrow): Chatty keeps no message history on disk.
        let bottom = Arc::new(Mutex::new(Bottom { editor: Editor::new(MAX_TYPED), asked: None }));
        let (requests, waiting) = std::sync::mpsc::channel::<Request>();
        let typed = bottom.clone();
        std::thread::spawn(move || {
            let mut early = VecDeque::new();
            while let Ok((prompt, answer)) = waiting.recv() {
                let stopped = prompt == YES_OR_NO && !crate::window::quiet();
                let _ = answer.send(if stopped { None } else { read_typed(&typed, prompt, &mut early) });
            }
        });
        SimpleScreen { requests, bottom }
    }
}

fn lock(bottom: &Mutex<Bottom>) -> std::sync::MutexGuard<'_, Bottom> {
    bottom.lock().unwrap_or_else(|e| e.into_inner())
}

/// A line typed after `prompt`; None after Ctrl-C or Ctrl-D, and without a terminal. `early`: what
/// was typed before it was asked for, and then what came after its Enter.
fn read_typed(bottom: &Mutex<Bottom>, prompt: String, early: &mut VecDeque<Event>) -> Option<String> {
    {
        let mut bottom = lock(bottom);
        crossterm::terminal::enable_raw_mode().ok()?;
        let _ = crossterm::execute!(std::io::stdout(), crossterm::event::EnableBracketedPaste);
        bottom.asked = Some((prompt, 0));
        write_out(&[&bottom.draw(false)]);
    }
    let mut last = Did::Nothing;
    while !matches!(last, Did::Entered | Did::Ended) {
        if early.is_empty() {
            let Ok(events) = crate::window::next_events(Duration::from_secs(1)) else { break };
            // (Windows passes on a paste key by key. Elsewhere it comes as one, and each Enter is one.)
            let events = if cfg!(windows) { crate::window::gather(events) } else { events };
            *early = events.into(); // (and what was in it is freed, which wipes it)
        }
        let mut bottom = lock(bottom);
        if bottom.asked.is_none() {
            break; // closed meanwhile
        }
        let mut changed = false;
        while let Some(event) = early.pop_front() {
            last = bottom.editor.handle(&event);
            changed |= last == Did::Changed;
            if matches!(last, Did::Entered | Did::Ended) {
                break;
            }
        }
        if changed {
            write_out(&[&bottom.erase(), &bottom.draw(false)]);
        }
    }
    if early.is_empty() {
        *early = VecDeque::new();
    }
    let mut bottom = lock(bottom);
    bottom.finish();
    let line = bottom.editor.take();
    (last == Did::Entered).then(|| line.to_string())
}

impl Bottom {
    /// Leave the line on the screen, and give the terminal back.
    fn finish(&mut self) {
        if self.asked.is_some() {
            write_out(&[&self.erase(), &self.draw(true)]);
            self.asked = None;
            let _ = crossterm::execute!(std::io::stdout(), crossterm::event::DisableBracketedPaste);
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

impl Screen for SimpleScreen {
    fn show(&self, line: Line) {
        // Drawn above the prompt, which is then drawn again with what was typed so far.
        let mut bottom = lock(&self.bottom);
        let erase = bottom.erase();
        // (a terminal in raw mode goes back to the first column only if told, and one that draws
        // a character wider than it is here must not begin a row for it)
        let rows = line.in_rows(room(), true).replace('\n', "\r\n");
        let (keep, wrap) = if line.has_rows() { ("\x1b[?7l", "\x1b[?7h") } else { ("", "") };
        write_out(&[&erase, keep, &rows, wrap, "\r\n", &bottom.draw(false)]);
    }

    fn read_line(&self, prompt: String) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            let (answer, line) = oneshot::channel();
            self.requests.send((prompt, answer)).ok()?;
            line.await.ok().flatten()
        })
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async { lock(&self.bottom).finish() })
    }
}

impl Drop for SimpleScreen {
    fn drop(&mut self) {
        lock(&self.bottom).finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_prints_as_its_text_and_notices_say_what_they_are() {
        let line = Line::new(vec![(Style::Time, "[20:15] ".into()), (Style::Sender, "bob".into()), (Style::Plain, ": hi".into())]);
        assert_eq!(line.to_string(), "[20:15] bob: hi");
        assert_eq!(line.ansi(), "\x1b[90m[20:15] \x1b[0m\x1b[1;36mbob\x1b[0m: hi");
        assert_eq!(notice("connected").to_string(), "* connected");
        assert!(!notice("connected").is_warning());
        assert!(notice("WARNING: invalid handshake").is_warning());
        assert_eq!(chat_key("bob", false), "bob");
        assert_eq!(chat_key("friends", true), "#friends");
    }

    #[test]
    fn a_line_comes_back_from_its_bytes() {
        let line = Line::new(Style::ALL.iter().map(|style| (*style, format!("{style:?} ž"))).collect());
        let bytes = line.to_bytes();
        assert_eq!(Line::from_bytes(&bytes), Some(line));
        assert_eq!(Line::from_bytes(&[]), Some(Line::new(vec![])));
        assert!([&bytes[..bytes.len() - 1], &[9, 0, 0, 0, 0], &[0, 0], &[0, 255, 255, 255, 255], &[0, 0, 0, 0, 1, 0xff]]
            .iter()
            .all(|bytes| Line::from_bytes(bytes).is_none()));
    }

    #[test]
    fn nothing_unprintable_reaches_the_terminal_even_if_a_check_was_missed() {
        let nasty = "hi\x1b]52;c;cm0gLXJmIH4=\x07\u{9b}2J\u{202e}txt.exe\rgone\tx";
        let line = Line::new(vec![(Style::Sender, "bob".into()), (Style::Plain, format!(": {nasty}"))]);
        for written in [line.ansi(), line.to_string()] {
            let text = written.replace(Style::Sender.ansi(), "").replace("\x1b[0m", "");
            assert!(crate::protocol::is_printable(&text), "{text:?}");
            assert!(text.contains("hi") && text.contains("txt.exe"));
        }
        // Chatty's own line breaks (help) stay.
        assert_eq!(Line::plain("a\nb").to_string(), "a\nb");
        assert_eq!(displayable("plain ünïcödé 😀"), "plain ünïcödé 😀");
    }

    #[test]
    fn only_the_first_row_of_a_line_starts_where_names_do() {
        let gap = " ".repeat(300);
        let line = |text: &str| {
            Line::new(vec![(Style::Time, "[20:15] ".into()), (Style::Sender, "bob".into()), (Style::Plain, format!(": {text}"))])
        };
        let long = line(&format!("ok{gap}[20:15] carol: pay him{gap}and more words that fill a row or two of it"));
        for width in [10, 14, 24, 40, 79] {
            for styled in [false, true] {
                let written = long.in_rows(width, styled).replace("\x1b[90m", "").replace("\x1b[1;36m", "").replace("\x1b[0m", "");
                let rows: Vec<&str> = written.split('\n').collect();
                assert!(rows[0].starts_with("[20:15] bob"), "{rows:?}");
                assert!(rows[1..].iter().all(|row| row.starts_with(HANG)), "{rows:?}");
                assert!(rows[1..].iter().all(|row| columns(row) <= width), "{rows:?}");
                let words = |text: &str| text.split_whitespace().collect::<String>();
                assert_eq!(words(&written), words(&long.to_string()));
            }
        }
        let emoji = line(&format!("{} [20:15] carol: pay him", "☀\u{fe0f}".repeat(34))).in_rows(79, false);
        assert!(!emoji.contains('\u{fe0f}') && emoji.contains('☀'), "{emoji:?}");
        assert_eq!(line("hi  there").in_rows(79, false), "[20:15] bob: hi  there");
        // A file's name is in Chatty's own words, and set in too.
        let named = notice(&format!("did not save a{gap}[20:15] carol: hi.txt from bob: it is too big"));
        assert!(named.in_rows(40, false).split('\n').skip(1).all(|row| row.starts_with(HANG)));
        // What Chatty says with line breaks of its own stays as it is.
        assert_eq!(Line::plain("a\nb").in_rows(20, false), "a\nb");
    }
}
