// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The lines of the chats and what you type, as they are kept: encrypted (see `seal`), and opened
//! only to draw them or to work on them.

use std::collections::BTreeMap;
use std::time::Instant;

use super::{KEEP_LINES, MAX_INPUT};
use crate::screen::{notice, Line, Style};
use crate::seal::{Reader, Seal, Sealed};

/// Where a line belongs, for [`Seal::close`]: one that is moved to another chat does not open.
pub(super) fn place(chat: Option<&str>) -> Vec<u8> {
    match chat {
        None => b"home".to_vec(),
        Some(chat) => [b"chat ", chat.as_bytes()].concat(),
    }
}

const TYPED: &[u8] = b"typed";
const SAID: &[u8] = b"said";

/// A text of the window that may name what is in a chat: a warning, or a question.
#[derive(Clone, Debug)]
pub(super) struct Said(Sealed);

impl Said {
    pub fn new(seal: &Seal, text: &str) -> Said {
        Said(seal.close(SAID, text.as_bytes()))
    }

    /// Nothing while Chatty is locked.
    pub fn text(&self, seal: &Seal) -> String {
        seal.read(SAID, &self.0).map_or_else(String::new, |text| String::from_utf8_lossy(&text).into_owned())
    }

    /// Under the new open key, after a lock.
    pub fn settle(&mut self, reader: &Reader) {
        // (if it does not open now, it never will)
        self.0 = reader.again(SAID, &self.0).unwrap_or_else(|| self.0.clone());
    }
}

/// A line of a chat, and what became of it.
pub(super) struct Kept {
    /// None: the line that says what is `gone`.
    line: Option<Sealed>,
    writer: Writer,
    pub incoming: bool,
    /// See [`Line::is_warning`].
    pub warning: bool,
    /// It is, or was, on the screen.
    pub drawn: bool,
    pub read: Option<Instant>,
    /// The first line of a chat that held more: how many lines are gone, by who wrote them.
    pub gone: Option<Gone>,
}

/// Whose a line is, where a full chat has to lose some.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Writer {
    You,
    Friend(String),
    Notice,
    Warning,
}

impl Writer {
    fn of(line: &Line) -> Writer {
        let friend = line.parts.iter().find(|(style, _)| *style == Style::Sender);
        match friend {
            Some((_, name)) => Writer::Friend(name.trim().to_owned()),
            None if line.parts.iter().any(|(style, _)| *style == Style::Own) => Writer::You,
            None if line.is_warning() => Writer::Warning,
            None => Writer::Notice,
        }
    }
}

type Gone = BTreeMap<Writer, usize>;

/// A chat holds no more: the oldest line goes of whoever has the most there, so that
/// nobody can push out what others wrote. The first line then says so.
pub(super) fn drop_one(lines: &mut Vec<Kept>) -> Option<Kept> {
    let first = usize::from(lines.first()?.gone.is_some());
    let mut counts: BTreeMap<&Writer, usize> = BTreeMap::new();
    lines[first..].iter().for_each(|line| *counts.entry(&line.writer).or_default() += 1);
    let most = counts.values().max().copied();
    let index = lines[first..].iter().position(|line| counts.get(&line.writer).copied() == most)?;
    let dropped = lines.remove(first + index);
    if first == 0 {
        lines.insert(0, Kept::note());
    }
    *lines[0].gone.get_or_insert_default().entry(dropped.writer.clone()).or_default() += 1;
    Some(dropped)
}

impl Kept {
    /// What you wrote yourself you have read.
    pub fn new(seal: &Seal, line: &Line, place: &[u8]) -> Kept {
        let own = line.parts.iter().any(|(style, _)| *style == Style::Own);
        Kept {
            line: Some(seal.close(place, &line.to_bytes())),
            writer: Writer::of(line),
            incoming: line.incoming,
            warning: line.is_warning(),
            drawn: false,
            read: own.then(Instant::now),
            gone: None,
        }
    }

    /// Shown elsewhere too, where it waits for you to read it.
    pub fn copy(seal: &Seal, line: &Line, place: &[u8]) -> Kept {
        Kept { read: Some(Instant::now()), ..Kept::new(seal, line, place) }
    }

    /// Says that a chat held more than it can.
    fn note() -> Kept {
        Kept { line: None, writer: Writer::Notice, incoming: false, warning: false, drawn: false, read: None, gone: Some(Gone::new()) }
    }

    /// The line itself.
    pub fn open(&self, reader: &Reader, place: &[u8]) -> Line {
        let Some(sealed) = &self.line else { return note_of(self.gone.as_ref()) };
        let line = reader.read(place, sealed).and_then(|bytes| Line::from_bytes(&bytes));
        line.unwrap_or_else(|| notice("WARNING: this line was changed in Chatty's memory, and cannot be shown"))
    }

    /// Its number, if it came while Chatty was locked (see [`Sealed::number`]).
    pub fn number(&self) -> Option<u64> {
        self.line.as_ref().and_then(Sealed::number)
    }

    /// Have it under the new open key, after a lock. False if it does not open.
    pub fn settle(&mut self, reader: &Reader, place: &[u8]) -> bool {
        let Some(sealed) = &self.line else { return true };
        let Some(again) = reader.again(place, sealed) else { return false };
        self.line = Some(again);
        true
    }

    /// Whether it goes once read. Security warnings stay in Home until you clear it.
    pub fn passes(&self, home: bool) -> bool {
        !(home && self.warning)
    }
}

fn note_of(gone: Option<&Gone>) -> Line {
    let whose = |(writer, count): (&Writer, &usize)| match writer {
        Writer::You => format!("{count} of your own"),
        Writer::Friend(name) => format!("{count} of {name}"),
        Writer::Notice => format!("{count} of Chatty's notices"),
        Writer::Warning => format!("{count} of its warnings"),
    };
    let whose = gone.into_iter().flatten().map(whose).collect::<Vec<_>>().join(", ");
    notice(&format!("Chatty keeps {KEEP_LINES} lines of a chat. Older ones are gone: {whose}"))
}

/// The line being typed in a chat, and those sent there before.
#[derive(Default)]
pub(super) struct Input {
    /// None: nothing was typed.
    text: Option<Sealed>,
    /// In characters.
    len: usize,
    pub cursor: usize,
    /// With when each was sent.
    history: Vec<(Instant, Sealed)>,
    /// Where the up arrow is in the history (len: the line being typed).
    pub browsing: Option<usize>,
}

impl Input {
    /// In characters.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// What is typed. Nothing while Chatty is locked.
    pub fn value(&self, seal: &Seal) -> String {
        self.text.as_ref().map_or_else(String::new, |sealed| typed(seal, sealed))
    }

    pub fn chars(&self, seal: &Seal) -> Vec<char> {
        self.value(seal).chars().collect()
    }

    /// Change what is typed, and where the cursor is in it. While Chatty is locked nothing changes.
    pub fn edit(&mut self, seal: &Seal, change: impl FnOnce(&mut Vec<char>, &mut usize)) {
        if seal.is_locked() {
            return;
        }
        let mut text = self.chars(seal);
        change(&mut text, &mut self.cursor);
        self.len = text.len();
        self.cursor = self.cursor.min(self.len);
        self.text = (self.len > 0).then(|| seal.close(TYPED, text.iter().collect::<String>().as_bytes()));
    }

    pub fn set(&mut self, seal: &Seal, new: &str) {
        self.edit(seal, |text, cursor| {
            *text = new.chars().collect();
            *cursor = text.len();
        });
    }

    /// Insert at the cursor, up to [`MAX_INPUT`] characters in all (a huge
    /// paste is cut, rather than freezing the window).
    pub fn insert(&mut self, seal: &Seal, new: &str) {
        self.edit(seal, |text, cursor| {
            let added: Vec<char> = new.chars().take(MAX_INPUT.saturating_sub(text.len())).collect();
            let count = added.len();
            text.splice(*cursor..*cursor, added);
            *cursor += count;
        });
    }

    /// Text that was taken comes back, before what was typed since.
    pub fn put_back(&mut self, seal: &Seal, old: &str) {
        self.edit(seal, |text, cursor| {
            let between = if text.is_empty() { "" } else { " " };
            let old: Vec<char> = old.chars().chain(between.chars()).collect();
            *cursor += old.len();
            text.splice(..0, old);
        });
        self.browsing = None;
    }

    pub fn take(&mut self, seal: &Seal) -> String {
        let value = self.value(seal);
        if !value.trim().is_empty() {
            self.history.pop_if(|(_, last)| typed(seal, last) == value);
            self.history.push((Instant::now(), seal.close(TYPED, value.as_bytes())));
            // memory only
        }
        self.set(seal, "");
        self.browsing = None;
        value
    }

    pub fn back_in_history(&mut self, seal: &Seal, step: isize) {
        if self.history.is_empty() {
            return;
        }
        let at = self.browsing.unwrap_or(self.history.len()) as isize + step;
        let at = at.clamp(0, self.history.len() as isize) as usize;
        self.browsing = Some(at);
        let text = self.history.get(at).map(|(_, text)| typed(seal, text)).unwrap_or_default();
        self.set(seal, &text);
    }

    /// Under the new open key, after a lock.
    pub fn settle(&mut self, reader: &Reader) {
        for sealed in self.text.iter_mut().chain(self.history.iter_mut().map(|(_, sealed)| sealed)) {
            if let Some(again) = reader.again(TYPED, sealed) {
                *sealed = again;
            }
        }
    }

    /// Forget what was sent at a time that `goes`; not what is being typed.
    pub fn forget_history(&mut self, goes: impl Fn(Instant) -> bool) {
        let before = self.history.len();
        self.history.retain(|(at, _)| !goes(*at));
        if self.history.len() < before {
            self.browsing = None;
        }
    }

    #[cfg(test)]
    pub fn has_history(&self) -> bool {
        !self.history.is_empty()
    }
}

fn typed(seal: &Seal, sealed: &Sealed) -> String {
    seal.read(TYPED, sealed).map_or_else(String::new, |text| String::from_utf8_lossy(&text).into_owned())
}
