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

use std::fmt;
use std::future::Future;
use std::io::{BufRead, Write};
use std::pin::Pin;
use std::sync::Mutex;

use tokio::sync::{mpsc, oneshot};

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

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How a part of a line looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

    /// The next yes-or-no prompt answers `question` (a screen that offers
    /// the answers shows it with them). Told directly, not guessed from the
    /// last notice: a notice from the network can arrive in between.
    fn asking(&self, _question: &str) {}

    /// Hide the chats until your passphrase is typed; false if this screen can't.
    fn lock(&self) -> bool {
        false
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

/// Lines from standard input, read in a thread of their own (so they never
/// block the chat); the channel ends at the end of input, or at unreadable input.
pub fn stdin_lines() -> mpsc::UnboundedReceiver<String> {
    let (sender, receiver) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        loop {
            let mut line = String::new();
            match stdin.lock().read_line(&mut line) {
                Ok(0) | Err(_) => return, // the end, or not UTF-8: end as at EOF, not hang
                Ok(_) => {
                    let line = line.strip_suffix('\n').unwrap_or(&line);
                    let line = line.strip_suffix('\r').unwrap_or(line);
                    if sender.send(line.to_owned()).is_err() {
                        return;
                    }
                }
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
        let _ = writeln!(out, "{line}");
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

/// A prompt at the bottom that shows who you talk to; incoming lines above it.
pub struct SimpleScreen {
    requests: std::sync::mpsc::Sender<Request>,
    printer: Mutex<Option<Box<dyn rustyline::ExternalPrinter + Send>>>,
}

impl SimpleScreen {
    pub fn new() -> Result<SimpleScreen, String> {
        // In-memory history only (the up arrow): Chatty keeps no message history on disk.
        let mut editor = rustyline::DefaultEditor::new().map_err(|e| e.to_string())?;
        let printer = editor.create_external_printer().map_err(|e| e.to_string())?;
        let (requests, waiting) = std::sync::mpsc::channel::<Request>();
        std::thread::spawn(move || {
            while let Ok((prompt, answer)) = waiting.recv() {
                if prompt == YES_OR_NO && !crate::window::quiet() {
                    let _ = answer.send(None);
                    continue;
                }
                let line = match editor.readline(&prompt) {
                    Ok(line) => {
                        let _ = editor.add_history_entry(line.as_str());
                        Some(line)
                    }
                    Err(_) => None, // Ctrl-D, Ctrl-C
                };
                let _ = answer.send(line);
            }
        });
        Ok(SimpleScreen { requests, printer: Mutex::new(Some(Box::new(printer))) })
    }
}

impl Screen for SimpleScreen {
    fn show(&self, line: Line) {
        // Drawn above the prompt, which is then drawn again with what was typed so far.
        let mut printer = self.printer.lock().unwrap();
        let printed = printer.as_mut().map(|p| p.print(line.ansi()));
        if !matches!(printed, Some(Ok(()))) {
            println!("{}", line.ansi());
        }
    }

    fn read_line(&self, prompt: String) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            let (answer, line) = oneshot::channel();
            self.requests.send((prompt, answer)).ok()?;
            line.await.ok().flatten()
        })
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
}
