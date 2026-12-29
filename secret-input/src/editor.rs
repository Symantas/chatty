// Copyright (c) 2026 Symantas. Free for noncommercial use: PolyForm Noncommercial 1.0.0. See the file LICENSE beside src/.

//! A line being typed: its text, its cursor, and the lines before it.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

/// So many lines typed before are kept.
const HISTORY: usize = 100;

/// Characters that are overwritten wherever they were.
#[derive(Clone, Default, PartialEq, Eq)]
struct Text(Vec<char>);

impl Text {
    fn insert(&mut self, at: usize, c: char) {
        if self.0.len() == self.0.capacity() {
            // By hand: a Vec that grows moves its text, and frees the old place as it is.
            let mut larger = Vec::with_capacity((2 * self.0.len()).max(256));
            larger.extend_from_slice(&self.0);
            std::mem::replace(&mut self.0, larger).zeroize();
        }
        self.0.insert(at, c);
    }

    fn remove(&mut self, from: usize, to: usize) {
        self.0.copy_within(to.., from);
        let left = self.0.len() - (to - from);
        self.0[left..].zeroize();
        self.0.truncate(left);
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// What an event did to the line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Did {
    /// Nothing that shows.
    Nothing,
    /// The line looks different now.
    Changed,
    /// Enter: take the line with [`Editor::take`].
    Entered,
    /// Ctrl-C, or Ctrl-D on an empty line.
    Ended,
}

/// The line at the bottom of a screen that has no window: feed it events, draw it, and take the line on Enter.
///
/// It keeps the last 100 lines in its history, until it is dropped. So give a passphrase an `Editor` of its own,
/// and drop that as soon as you have taken the line.
pub struct Editor {
    text: Text,
    cursor: usize,
    /// At most so many characters: what does not fit is left out.
    most: usize,
    history: Vec<Text>,
    /// Which line of the history is shown, and what was typed before it.
    browsing: Option<(usize, Text)>,
}

/// How a line looks on the screen, from its first row on.
/// `{:?}` does not show its text.
#[derive(PartialEq, Eq)]
pub struct Drawn {
    /// Its rows, with `\r\n` between them.
    pub text: Zeroizing<String>,
    /// The last of its rows, counted from 0.
    pub last_row: usize,
    /// Where the cursor belongs.
    pub row: usize,
    /// See `row`.
    pub column: usize,
}

impl fmt::Debug for Drawn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Drawn { text, last_row, row, column } = self;
        write!(f, "Drawn({} bytes, last_row: {last_row}, row: {row}, column: {column})", text.len())
    }
}

impl Editor {
    /// An empty line, of at most `most` characters. What is typed past that is left out.
    pub fn new(most: usize) -> Editor {
        Editor { text: Text::default(), cursor: 0, most, history: Vec::new(), browsing: None }
    }

    /// The line. It is in the history from now on, and the next one is empty.
    pub fn take(&mut self) -> Zeroizing<String> {
        let mut line = Zeroizing::new(String::with_capacity(4 * self.text.0.len()));
        line.extend(self.text.0.iter());
        let text = std::mem::take(&mut self.text);
        (self.cursor, self.browsing) = (0, None);
        if !text.0.is_empty() && self.history.last() != Some(&text) {
            if self.history.len() == HISTORY {
                self.history.remove(0);
            }
            self.history.push(text);
        }
        line
    }

    /// Do what this event asks: type, delete, move, or look through the history. A key let go does nothing.
    pub fn handle(&mut self, event: &Event) -> Did {
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => self.key(key),
            Event::Paste(text) => {
                text.chars().for_each(|c| self.insert(if matches!(c, '\r' | '\n' | '\t') { ' ' } else { c }));
                Did::Changed
            }
            Event::Resize(..) => Did::Changed,
            _ => Did::Nothing,
        }
    }

    fn key(&mut self, key: &KeyEvent) -> Did {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let end = self.text.0.len();
        let at = self.cursor;
        match key.code {
            KeyCode::Enter => return Did::Entered,
            KeyCode::Char('j' | 'm') if control => return Did::Entered,
            KeyCode::Char('c') if control => return Did::Ended,
            KeyCode::Char('d') if control && end == 0 => return Did::Ended,
            KeyCode::Left | KeyCode::Char('b') if control && key.code == KeyCode::Left || alt => self.cursor = self.word_before(),
            KeyCode::Right | KeyCode::Char('f') if control && key.code == KeyCode::Right || alt => self.cursor = self.word_after(),
            KeyCode::Backspace if alt => self.remove(self.word_before(), at),
            KeyCode::Char('w') if control => self.remove(self.word_before(), at),
            KeyCode::Char('d') if alt => self.remove(at, self.word_after()),
            KeyCode::Char('u') if control => self.remove(0, at),
            KeyCode::Char('k') if control => self.remove(at, end),
            KeyCode::Char('h') if control => self.remove(at.saturating_sub(1), at),
            KeyCode::Char('d') if control => self.remove(at, (at + 1).min(end)),
            KeyCode::Char('a') if control => self.cursor = 0,
            KeyCode::Char('e') if control => self.cursor = end,
            KeyCode::Char('b') if control => self.cursor = at.saturating_sub(1),
            KeyCode::Char('f') if control => self.cursor = (at + 1).min(end),
            KeyCode::Char('p') if control => self.browse(true),
            KeyCode::Char('n') if control => self.browse(false),
            KeyCode::Char(c) if !control && !alt => self.insert(c),
            KeyCode::Tab => self.insert(' '),
            KeyCode::Backspace => self.remove(at.saturating_sub(1), at),
            KeyCode::Delete => self.remove(at, (at + 1).min(end)),
            KeyCode::Left => self.cursor = at.saturating_sub(1),
            KeyCode::Right => self.cursor = (at + 1).min(end),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = end,
            KeyCode::Up => self.browse(true),
            KeyCode::Down => self.browse(false),
            _ => return Did::Nothing,
        }
        Did::Changed
    }

    fn insert(&mut self, c: char) {
        if self.text.0.len() < self.most {
            self.text.insert(self.cursor, c);
            self.cursor += 1;
        }
    }

    fn remove(&mut self, from: usize, to: usize) {
        self.text.remove(from, to);
        self.cursor = from;
    }

    fn word_before(&self) -> usize {
        let before = &self.text.0[..self.cursor];
        let end = before.iter().rposition(|c| c.is_alphanumeric()).unwrap_or(0);
        before[..end].iter().rposition(|c| !c.is_alphanumeric()).map_or(0, |at| at + 1)
    }

    fn word_after(&self) -> usize {
        let text = &self.text.0;
        let start = (self.cursor..text.len()).find(|&at| text[at].is_alphanumeric()).unwrap_or(text.len());
        (start..text.len()).find(|&at| !text[at].is_alphanumeric()).unwrap_or(text.len())
    }

    /// The line before (`up`) or after the one shown.
    fn browse(&mut self, up: bool) {
        let shown = self.browsing.as_ref().map_or(self.history.len(), |(at, _)| *at);
        let Some(next) = (if up { shown.checked_sub(1) } else { Some(shown + 1).filter(|&next| next <= self.history.len()) }) else {
            return;
        };
        let shown = if next == self.history.len() {
            self.browsing.take().map(|(_, typed)| typed)
        } else {
            match &mut self.browsing {
                Some((at, _)) => *at = next,
                None => self.browsing = Some((next, std::mem::take(&mut self.text))),
            }
            Some(self.history[next].clone())
        };
        self.text = shown.unwrap_or_default();
        self.cursor = self.text.0.len();
    }

    /// The line after `prompt` on a screen of `columns` and at most `rows`: of a longer one, the
    /// part with the cursor. `look` says how a character is shown, and how many columns that takes.
    pub fn draw(&self, prompt: &str, columns: usize, rows: usize, look: impl Fn(char) -> (char, usize)) -> Drawn {
        let columns = columns.max(2);
        let shown = || prompt.chars().chain(self.text.0.iter().copied()).map(&look);
        let cursor_at = prompt.chars().count() + self.cursor;
        // Where each character goes: in one that does not fit the row, on the next.
        let place = |row: &mut usize, column: &mut usize, width: usize| {
            if *column + width > columns {
                (*row, *column) = (*row + 1, 0);
            }
        };
        let (mut row, mut column) = (0, 0);
        let mut cursor = (0, 0);
        for (i, (_, width)) in shown().enumerate() {
            place(&mut row, &mut column, width);
            if i == cursor_at {
                cursor = (row, column);
            }
            column += width;
        }
        // After the last one there is room for the cursor, too.
        place(&mut row, &mut column, 1);
        if cursor_at == shown().count() {
            cursor = (row, column);
        }
        let last = row;
        let rows = rows.max(1);
        let first = if last < rows { 0 } else { (cursor.0 + 1).saturating_sub(rows) };
        let end = last.min(first + rows - 1);
        let mut text = Zeroizing::new(String::with_capacity(4 * shown().count() + 2 * (end - first)));
        (row, column) = (0, 0);
        let mut written = first;
        for (c, width) in shown() {
            place(&mut row, &mut column, width);
            if (first..=end).contains(&row) {
                if row > written {
                    text.push_str("\r\n");
                    written = row;
                }
                text.push(c);
            }
            column += width;
        }
        if end > written {
            text.push_str("\r\n");
        }
        Drawn { text, last_row: end - first, row: cursor.0 - first, column: cursor.1 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(editor: &mut Editor, code: KeyCode, modifiers: KeyModifiers) -> Did {
        editor.handle(&Event::Key(KeyEvent::new(code, modifiers)))
    }

    fn type_in(editor: &mut Editor, text: &str) {
        text.chars().for_each(|c| assert_eq!(press(editor, KeyCode::Char(c), KeyModifiers::NONE), Did::Changed));
    }

    fn text(editor: &Editor) -> String {
        editor.text.0.iter().collect()
    }

    const NONE: KeyModifiers = KeyModifiers::NONE;
    const CONTROL: KeyModifiers = KeyModifiers::CONTROL;

    #[test]
    fn a_line_is_edited_anywhere() {
        let mut editor = Editor::new(100);
        type_in(&mut editor, "labas rytas, Šarūnai");
        press(&mut editor, KeyCode::Left, CONTROL);
        press(&mut editor, KeyCode::Char('w'), CONTROL);
        assert_eq!(text(&editor), "labas Šarūnai");
        press(&mut editor, KeyCode::Home, NONE);
        press(&mut editor, KeyCode::Delete, NONE);
        type_in(&mut editor, "L");
        press(&mut editor, KeyCode::Char('d'), KeyModifiers::ALT);
        assert_eq!(text(&editor), "L Šarūnai");
        press(&mut editor, KeyCode::End, NONE);
        press(&mut editor, KeyCode::Backspace, NONE);
        press(&mut editor, KeyCode::Char('b'), CONTROL);
        press(&mut editor, KeyCode::Char('k'), CONTROL);
        assert_eq!(text(&editor), "L Šarūn");
        press(&mut editor, KeyCode::Char('u'), CONTROL);
        assert_eq!(text(&editor), "");
        // Nothing left to take away, on either side.
        for code in [KeyCode::Backspace, KeyCode::Delete, KeyCode::Left, KeyCode::Right] {
            press(&mut editor, code, NONE);
            press(&mut editor, code, KeyModifiers::ALT);
        }
        assert_eq!(press(&mut editor, KeyCode::Char('d'), CONTROL), Did::Ended);
    }

    #[test]
    fn a_paste_is_one_line_and_never_enters() {
        let mut editor = Editor::new(8);
        assert_eq!(editor.handle(&Event::Paste("a\r\nb\tcdefgh".into())), Did::Changed);
        assert_eq!(text(&editor), "a  b cde", "and no longer than allowed");
        let release = KeyEvent { kind: KeyEventKind::Release, ..KeyEvent::new(KeyCode::Enter, NONE) };
        assert_eq!(editor.handle(&Event::Key(release)), Did::Nothing);
        assert_eq!(press(&mut editor, KeyCode::Enter, NONE), Did::Entered);
        assert_eq!(*editor.take(), "a  b cde");
    }

    #[test]
    fn the_history_gives_back_what_was_being_typed() {
        let mut editor = Editor::new(100);
        for line in ["one", "two", "two", ""] {
            type_in(&mut editor, line);
            assert_eq!(*editor.take(), line);
        }
        type_in(&mut editor, "thr");
        let mut after = |code| {
            press(&mut editor, code, NONE);
            text(&editor)
        };
        assert_eq!([after(KeyCode::Up), after(KeyCode::Up), after(KeyCode::Up)], ["two", "one", "one"]);
        assert_eq!([after(KeyCode::Down), after(KeyCode::Down), after(KeyCode::Down)], ["two", "thr", "thr"]);
        for i in 0..2 * HISTORY {
            type_in(&mut editor, &i.to_string());
            editor.take();
        }
        assert_eq!(editor.history.len(), HISTORY);
    }

    #[test]
    fn debugging_does_not_show_the_line() {
        let mut editor = Editor::new(100);
        type_in(&mut editor, "hunter2");
        let shown = format!("{:?}", editor.draw("> ", 80, 1, |c| (c, 1)));
        assert_eq!(shown, "Drawn(9 bytes, last_row: 0, row: 0, column: 9)");
    }

    #[test]
    fn it_is_drawn_row_by_row() {
        let look = |c: char| (c, if c == '中' { 2 } else { 1 });
        let drawn = |editor: &Editor, rows| {
            let drawn = editor.draw("> ", 5, rows, look);
            (drawn.text.to_string(), drawn.last_row, (drawn.row, drawn.column))
        };
        let mut editor = Editor::new(100);
        assert_eq!(drawn(&editor, 9), ("> ".into(), 0, (0, 2)));
        type_in(&mut editor, "ab");
        assert_eq!(drawn(&editor, 9), ("> ab".into(), 0, (0, 4)));
        // A full row: the cursor is on the next.
        type_in(&mut editor, "c");
        assert_eq!(drawn(&editor, 9), ("> abc\r\n".into(), 1, (1, 0)));
        press(&mut editor, KeyCode::Backspace, NONE);
        // What does not fit goes to the next row as a whole.
        type_in(&mut editor, "中d");
        assert_eq!(drawn(&editor, 9), ("> ab\r\n中d".into(), 1, (1, 3)));
        press(&mut editor, KeyCode::Left, NONE);
        press(&mut editor, KeyCode::Left, NONE);
        assert_eq!(drawn(&editor, 9), ("> ab\r\n中d".into(), 1, (1, 0)));
        // More than fits on the screen: the part with the cursor.
        press(&mut editor, KeyCode::End, NONE);
        type_in(&mut editor, "efghijkl");
        assert_eq!(drawn(&editor, 2), ("ghijk\r\nl".into(), 1, (1, 1)));
        press(&mut editor, KeyCode::Home, NONE);
        assert_eq!(drawn(&editor, 2), ("> ab\r\n中def".into(), 1, (0, 2)));
    }
}
