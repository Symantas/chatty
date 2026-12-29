// Copyright (c) 2026 Symantas. Free for noncommercial use: PolyForm Noncommercial 1.0.0. See the file LICENSE beside src/.

//! What the bytes of a terminal mean: UTF-8, control characters, and the escape sequences of
//! xterm and those that follow it. The bytes come from outside: whatever they are, this never
//! panics, never waits for more than it must, and drops a sequence it does not know as a whole.

use crate::event::{Event, KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use crate::wiped::Wiped;

const PASTE_ENDS: &[u8] = b"\x1b[201~";
/// A longer paste comes in parts of this many bytes, so that one without an end is no trouble.
const MOST_PASTED: usize = 1 << 20;
/// No sequence that means anything is longer.
const LONGEST: usize = 64;

/// Turns bytes into events, and wipes them once it has. [`crate::read`] does this for standard input; use it
/// yourself for bytes from elsewhere, such as a terminal at the other end of a connection.
///
/// ```
/// use secret_input::{Event, KeyCode, Parser};
///
/// let mut parser = Parser::new();
/// parser.push(b"\x1b[A"); // what the Up key sends
/// let event = parser.next_event();
/// assert!(matches!(event, Some(Event::Key(key)) if key.code == KeyCode::Up));
/// assert!(parser.next_event().is_none());
/// ```
///
/// An Esc on its own may be the key or the start of more. If [`waits_after_esc`](Parser::waits_after_esc) and nothing
/// follows for some 20 ms, it was the key: [`take_esc`](Parser::take_esc) gives it to you.
#[derive(Default)]
pub struct Parser {
    /// Not understood yet.
    bytes: Wiped,
    /// What was pasted so far, within a paste.
    paste: Option<Wiped>,
}

/// What the first bytes are.
enum Front {
    /// So many bytes, and what they mean (None: nothing).
    Is(usize, Option<Event>),
    /// More bytes have to come first.
    Partial,
    PasteStarts(usize),
}

impl Parser {
    /// One that has seen nothing yet.
    pub fn new() -> Parser {
        Parser { bytes: Wiped::with_capacity(4096), paste: None }
    }

    /// More bytes. Your own copy of them is yours to wipe.
    pub fn push(&mut self, bytes: &[u8]) {
        self.bytes.push(bytes);
    }

    /// Whether only an Esc is left: the key, or the start of a sequence whose rest is on its way.
    pub fn waits_after_esc(&self) -> bool {
        self.paste.is_none() && *self.bytes == *b"\x1b"
    }

    /// The Esc that is left was the key.
    pub fn take_esc(&mut self) -> Option<Event> {
        self.waits_after_esc().then(|| {
            self.bytes.drop_front(1);
            key(KeyCode::Esc, KeyModifiers::NONE)
        })
    }

    /// The next event in the bytes so far.
    pub fn next_event(&mut self) -> Option<Event> {
        loop {
            if self.paste.is_some() {
                return self.pasted();
            }
            match front(&self.bytes) {
                Front::Is(length, event) => {
                    self.bytes.drop_front(length);
                    if event.is_some() {
                        return event;
                    }
                }
                Front::PasteStarts(length) => {
                    self.bytes.drop_front(length);
                    self.paste = Some(Wiped::with_capacity(4096));
                }
                Front::Partial => return None,
            }
        }
    }

    fn pasted(&mut self) -> Option<Event> {
        let paste = self.paste.as_mut()?;
        if let Some(end) = self.bytes.windows(PASTE_ENDS.len()).position(|bytes| bytes == PASTE_ENDS) {
            paste.push(&self.bytes[..end]);
            self.bytes.drop_front(end + PASTE_ENDS.len());
            return self.paste.take().map(|paste| Event::Paste(paste.into_text().into()));
        }
        // All but what may be the start of its end.
        let kept = (1..PASTE_ENDS.len()).rev().find(|&length| self.bytes.ends_with(&PASTE_ENDS[..length])).unwrap_or(0);
        let more = self.bytes.len() - kept;
        paste.push(&self.bytes[..more]);
        self.bytes.drop_front(more);
        if paste.len() < MOST_PASTED {
            return None;
        }
        // Not in the middle of a character.
        let cut = match std::str::from_utf8(&paste[paste.len() - 4..]) {
            Err(e) if e.error_len().is_none() => paste.len() - 4 + e.valid_up_to(),
            // (its start may be in the middle of one, which hides how it ends)
            Err(_) => {
                (paste.len() - 3..paste.len()).find(|&at| paste[at] >= 0xc0 && at + width(paste[at]) > paste.len()).unwrap_or(paste.len())
            }
            Ok(_) => paste.len(),
        };
        let mut next = Wiped::with_capacity(4096);
        next.push(&paste[cut..]);
        paste.truncate(cut);
        self.paste.replace(next).map(|part| Event::Paste(part.into_text().into()))
    }
}

/// How many bytes a character has that starts with this one.
fn width(first: u8) -> usize {
    match first {
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xff => 4,
        _ => 1,
    }
}

fn key(code: KeyCode, modifiers: KeyModifiers) -> Event {
    Event::Key(KeyEvent::new(code, modifiers))
}

fn front(bytes: &[u8]) -> Front {
    match bytes {
        [] | [0x1b] => Front::Partial,
        [0x1b, b'[', ..] => sequence(bytes),
        [0x1b, b'O'] => Front::Partial,
        [0x1b, b'O', named, ..] => Front::Is(3, by_letter(*named).map(|code| key(code, KeyModifiers::NONE))),
        [0x1b, 0x1b, ..] => Front::Is(1, Some(key(KeyCode::Esc, KeyModifiers::NONE))),
        [0x1b, rest @ ..] => match character(rest) {
            Front::Is(length, Some(Event::Key(with))) => Front::Is(length + 1, Some(key(with.code, with.modifiers | KeyModifiers::ALT))),
            Front::Is(length, _) => Front::Is(length + 1, None),
            other => other,
        },
        _ => character(bytes),
    }
}

/// A character, or a key that sends a control character.
fn character(bytes: &[u8]) -> Front {
    let control = |c: u8| Some(key(KeyCode::Char(c.into()), KeyModifiers::CONTROL));
    let event = match bytes[0] {
        b'\r' => Some(key(KeyCode::Enter, KeyModifiers::NONE)),
        b'\t' => Some(key(KeyCode::Tab, KeyModifiers::NONE)),
        0x7f => Some(key(KeyCode::Backspace, KeyModifiers::NONE)),
        0 => control(b' '),
        c @ 0x01..=0x1a => control(c - 1 + b'a'),
        c @ 0x1c..=0x1f => control(c - 0x1c + b'4'),
        first => {
            let length = width(first);
            return match std::str::from_utf8(&bytes[..length.min(bytes.len())]) {
                Ok(text) => Front::Is(length, text.chars().next().map(typed)),
                Err(e) if e.error_len().is_none() => Front::Partial,
                Err(_) => Front::Is(1, None), // no text: skip it
            };
        }
    };
    Front::Is(1, event)
}

fn typed(c: char) -> Event {
    key(KeyCode::Char(c), if c.is_uppercase() { KeyModifiers::SHIFT } else { KeyModifiers::NONE })
}

/// The keys whose sequence ends with a letter.
fn by_letter(letter: u8) -> Option<KeyCode> {
    Some(match letter {
        b'A' => KeyCode::Up,
        b'B' => KeyCode::Down,
        b'C' => KeyCode::Right,
        b'D' => KeyCode::Left,
        b'F' => KeyCode::End,
        b'H' => KeyCode::Home,
        b'P'..=b'S' => KeyCode::F(letter - b'P' + 1),
        _ => return None,
    })
}

/// The keys whose sequence is a number and `~`.
fn by_number(number: u32) -> Option<KeyCode> {
    Some(match number {
        1 | 7 => KeyCode::Home,
        2 => KeyCode::Insert,
        3 => KeyCode::Delete,
        4 | 8 => KeyCode::End,
        5 => KeyCode::PageUp,
        6 => KeyCode::PageDown,
        11..=15 => KeyCode::F(number as u8 - 10),
        17..=21 => KeyCode::F(number as u8 - 11),
        23..=26 => KeyCode::F(number as u8 - 12),
        28 | 29 => KeyCode::F(number as u8 - 13),
        31..=34 => KeyCode::F(number as u8 - 14),
        _ => return None,
    })
}

/// What starts with Esc and `[`.
fn sequence(bytes: &[u8]) -> Front {
    match bytes.get(2) {
        // Old ones that go on after their last letter: F1 to F5 of Linux' own console, and the mouse.
        Some(b'[') => {
            let Some(&letter) = bytes.get(3) else { return Front::Partial };
            let named = (b'A'..=b'E').contains(&letter).then(|| key(KeyCode::F(letter.wrapping_sub(b'A') + 1), KeyModifiers::NONE));
            return Front::Is(4, named);
        }
        Some(b'M') => {
            let [button, column, row] = *bytes.get(3..).unwrap_or_default().first_chunk().unwrap_or(&[0; 3]);
            if bytes.len() < 6 {
                return Front::Partial;
            }
            let at = |byte: u8| u32::from(byte).saturating_sub(32);
            return Front::Is(6, mouse(at(button), at(column), at(row), false));
        }
        _ => {}
    }
    let Some(end) = bytes[2..].iter().position(|byte| !(0x20..=0x3f).contains(byte)).map(|at| at + 2) else {
        // (one that never ends is dropped, bit by bit)
        return if bytes.len() < LONGEST { Front::Partial } else { Front::Is(bytes.len(), None) };
    };
    let last = bytes[end];
    if !(0x40..=0x7e).contains(&last) {
        return Front::Is(end, None); // cut off by something else, which counts
    }
    let length = end + 1;
    let (private, numbers) = match &bytes[2..end] {
        [b'<', numbers @ ..] => (true, numbers),
        numbers => (false, numbers),
    };
    // `1;5:1`: numbers with parts of their own, of which the first counts here.
    let mut numbers = numbers.split(|byte| *byte == b';').map(|number| {
        let number = number.split(|byte| *byte == b':').next().unwrap_or_default();
        std::str::from_utf8(number).ok().and_then(|number| number.parse::<u32>().ok())
    });
    let mut next = || numbers.next().flatten();
    let (first, second, third) = (next(), next(), next());
    let modifiers = KeyModifiers::from_terminal(second.unwrap_or(1));
    let event = match last {
        b'M' | b'm' if private => match (first, second, third) {
            (Some(button), Some(column), Some(row)) => mouse(button, column, row, last == b'm'),
            _ => None,
        },
        _ if private => None,
        b'M' => match (first, second, third) {
            (Some(button), Some(column), Some(row)) => mouse(button.saturating_sub(32), column, row, false),
            _ => None,
        },
        b'I' => Some(Event::FocusGained),
        b'O' => Some(Event::FocusLost),
        b'Z' => Some(key(KeyCode::BackTab, KeyModifiers::SHIFT)),
        b'R' if first.is_some() => None, // where the cursor is: an answer, and no key
        b'~' if first == Some(200) => return Front::PasteStarts(length),
        b'~' => first.and_then(by_number).map(|code| key(code, modifiers)),
        b'u' => first.and_then(char::from_u32).and_then(|c| {
            let code = match c {
                '\r' => KeyCode::Enter,
                '\t' if modifiers.contains(KeyModifiers::SHIFT) => KeyCode::BackTab,
                '\t' => KeyCode::Tab,
                '\x1b' => KeyCode::Esc,
                '\x7f' => KeyCode::Backspace,
                c if c.is_control() => return None,
                c => KeyCode::Char(c),
            };
            Some(key(code, modifiers))
        }),
        letter => by_letter(letter).map(|code| key(code, modifiers)),
    };
    Front::Is(length, event)
}

/// `column` and `row` count from 1 here.
fn mouse(code: u32, column: u32, row: u32, up: bool) -> Option<Event> {
    let dragged = code & 32 != 0;
    let button = match code & 3 {
        0 => Some(MouseButton::Left),
        1 => Some(MouseButton::Middle),
        2 => Some(MouseButton::Right),
        _ => None,
    };
    let kind = match (code & 0xc0, button) {
        (0, Some(button)) if up => MouseEventKind::Up(button),
        (0, Some(button)) if dragged => MouseEventKind::Drag(button),
        (0, Some(button)) => MouseEventKind::Down(button),
        (0, None) if dragged => MouseEventKind::Moved,
        (0, None) => MouseEventKind::Up(MouseButton::Left), // (which one, the old way does not say)
        (0x40, _) => match code & 3 {
            0 => MouseEventKind::ScrollUp,
            1 => MouseEventKind::ScrollDown,
            2 => MouseEventKind::ScrollLeft,
            _ => MouseEventKind::ScrollRight,
        },
        _ => return None,
    };
    let mut modifiers = KeyModifiers::NONE;
    for (bit, modifier) in [(4, KeyModifiers::SHIFT), (8, KeyModifiers::ALT), (16, KeyModifiers::CONTROL)] {
        if code & bit != 0 {
            modifiers |= modifier;
        }
    }
    let place = |at: u32| u16::try_from(at.saturating_sub(1)).unwrap_or(u16::MAX);
    Some(Event::Mouse(MouseEvent { kind, column: place(column), row: place(row), modifiers }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All events of `bytes`, whether they come at once or one by one.
    fn events(bytes: &[u8]) -> Vec<Event> {
        let mut at_once = Parser::new();
        at_once.push(bytes);
        let at_once: Vec<_> = std::iter::from_fn(|| at_once.next_event().or_else(|| at_once.take_esc())).collect();
        let mut parser = Parser::new();
        let mut one_by_one = Vec::new();
        for byte in bytes {
            parser.push(&[*byte]);
            one_by_one.extend(std::iter::from_fn(|| parser.next_event()));
        }
        one_by_one.extend(parser.take_esc());
        assert_eq!(at_once, one_by_one, "{bytes:?}");
        at_once
    }

    fn plain(code: KeyCode) -> Event {
        key(code, KeyModifiers::NONE)
    }

    #[test]
    fn letters_of_any_language() {
        for c in "aą2ž€@中😀 ė".chars() {
            assert_eq!(events(c.to_string().as_bytes()), [plain(KeyCode::Char(c))]);
        }
        assert_eq!(events("Š".as_bytes()), [key(KeyCode::Char('Š'), KeyModifiers::SHIFT)]);
        // A letter and its accent, as some input methods send them.
        assert_eq!(events("e\u{307}".as_bytes()).len(), 2);
        // What is no text is skipped, and what follows it is heard.
        assert_eq!(events(b"\xff\xc4a\x80b\xe2\x82"), [plain(KeyCode::Char('a')), plain(KeyCode::Char('b'))]);
    }

    #[test]
    fn keys_that_are_no_letters() {
        let control = |c| key(KeyCode::Char(c), KeyModifiers::CONTROL);
        assert_eq!(
            events(b"\r\t\x7f\x08\x03\n\x00\x1c"),
            [
                plain(KeyCode::Enter),
                plain(KeyCode::Tab),
                plain(KeyCode::Backspace),
                control('h'),
                control('c'),
                control('j'),
                control(' '),
                control('4')
            ]
        );
        let sequences: [(&str, KeyCode); 18] = [
            ("[A", KeyCode::Up),
            ("OB", KeyCode::Down),
            ("[C", KeyCode::Right),
            ("OD", KeyCode::Left),
            ("[H", KeyCode::Home),
            ("[1~", KeyCode::Home),
            ("[F", KeyCode::End),
            ("[8~", KeyCode::End),
            ("[2~", KeyCode::Insert),
            ("[3~", KeyCode::Delete),
            ("[5~", KeyCode::PageUp),
            ("[6~", KeyCode::PageDown),
            ("OP", KeyCode::F(1)),
            ("[[A", KeyCode::F(1)),
            ("[15~", KeyCode::F(5)),
            ("[24~", KeyCode::F(12)),
            ("[27u", KeyCode::Esc),
            ("[13u", KeyCode::Enter),
        ];
        for (sequence, code) in sequences {
            assert_eq!(events(format!("\x1b{sequence}").as_bytes()), [plain(code)], "{sequence}");
        }
        assert_eq!(events(b"\x1b[Z"), [key(KeyCode::BackTab, KeyModifiers::SHIFT)]);
        assert_eq!(events(b"\x1b[1;5A"), [key(KeyCode::Up, KeyModifiers::CONTROL)]);
        assert_eq!(events(b"\x1b[3;4~"), [key(KeyCode::Delete, KeyModifiers::SHIFT | KeyModifiers::ALT)]);
        assert_eq!(events(b"\x1bn"), [key(KeyCode::Char('n'), KeyModifiers::ALT)]);
        assert_eq!(events("\x1bą".as_bytes()), [key(KeyCode::Char('ą'), KeyModifiers::ALT)]);
    }

    #[test]
    fn esc_is_a_key_unless_a_sequence_follows() {
        assert_eq!(events(b"\x1b"), [plain(KeyCode::Esc)]);
        assert_eq!(events(b"\x1b\x1b"), [plain(KeyCode::Esc), plain(KeyCode::Esc)]);
        assert_eq!(events(b"\x1b\x1b[A"), [plain(KeyCode::Esc), plain(KeyCode::Up)]);
        let mut parser = Parser::new();
        parser.push(b"\x1b");
        assert!(parser.next_event().is_none() && parser.waits_after_esc());
    }

    #[test]
    fn the_mouse_and_the_focus() {
        let at = |kind, column, row, modifiers| Event::Mouse(MouseEvent { kind, column, row, modifiers });
        const NONE: KeyModifiers = KeyModifiers::NONE;
        assert_eq!(events(b"\x1b[<0;20;10M"), [at(MouseEventKind::Down(MouseButton::Left), 19, 9, NONE)]);
        assert_eq!(events(b"\x1b[<2;1;1m"), [at(MouseEventKind::Up(MouseButton::Right), 0, 0, NONE)]);
        assert_eq!(events(b"\x1b[<32;1;1M"), [at(MouseEventKind::Drag(MouseButton::Left), 0, 0, NONE)]);
        assert_eq!(events(b"\x1b[<35;400;1M"), [at(MouseEventKind::Moved, 399, 0, NONE)]);
        assert_eq!(events(b"\x1b[<64;1;1M"), [at(MouseEventKind::ScrollUp, 0, 0, NONE)]);
        assert_eq!(events(b"\x1b[<81;1;1M"), [at(MouseEventKind::ScrollDown, 0, 0, KeyModifiers::CONTROL)]);
        assert_eq!(events(b"\x1b[32;30;40;M"), [at(MouseEventKind::Down(MouseButton::Left), 29, 39, NONE)]);
        assert_eq!(events(b"\x1b[M !!"), [at(MouseEventKind::Down(MouseButton::Left), 0, 0, NONE)]);
        assert_eq!(events(b"\x1b[I\x1b[O"), [Event::FocusGained, Event::FocusLost]);
        // Numbers that no terminal has.
        assert_eq!(events(b"\x1b[<0;0;99999999M"), [at(MouseEventKind::Down(MouseButton::Left), 0, u16::MAX, NONE)]);
        assert_eq!(events(b"\x1b[<99999999999;1;1M"), []);
    }

    #[test]
    fn answers_and_unknown_sequences_are_no_keys() {
        for nothing in ["[12;40R", "[?1;2c", "[99~", "[x", "Oz", "[<1M", "[;;;;;M"] {
            assert_eq!(events(format!("\x1b{nothing}a").as_bytes()), [plain(KeyCode::Char('a'))], "{nothing}");
        }
        assert_eq!(events(b"\x1b[1;\x03"), [key(KeyCode::Char('c'), KeyModifiers::CONTROL)], "cut off: the rest counts");
        // One without an end does not take the keys after it along for ever.
        let mut parser = Parser::new();
        parser.push(format!("\x1b[{}", "1".repeat(LONGEST)).as_bytes());
        assert!(parser.next_event().is_none());
        parser.push(b"a");
        assert_eq!(parser.next_event(), Some(plain(KeyCode::Char('a'))));
    }

    #[test]
    fn a_paste_is_one_text_whatever_is_in_it() {
        let pasted = "ačiū\r\n\x1b[A\x1b[20\x03 😀";
        let bytes = format!("a\x1b[200~{pasted}\x1b[201~b");
        assert_eq!(events(bytes.as_bytes()), [plain(KeyCode::Char('a')), Event::Paste(pasted.into()), plain(KeyCode::Char('b'))]);
        assert_eq!(events(b"\x1b[200~\x1b[201~"), [Event::Paste("".into())]);
        assert_eq!(events(b"\x1b[200~\xff\x1b[201~"), [Event::Paste("\u{fffd}".into())]);
    }

    #[test]
    fn a_very_long_paste_comes_in_parts_and_loses_nothing() {
        for start in ["", "a", "ab", "abc"] {
            let long = format!("{start}{}", "ą😀€".repeat(300_000));
            let mut parser = Parser::new();
            let mut text = String::new();
            let mut parts = 0;
            for bytes in format!("\x1b[200~{long}\x1b[201~").as_bytes().chunks(1000) {
                parser.push(bytes);
                while let Some(event) = parser.next_event() {
                    let Event::Paste(part) = event else { panic!("{event:?}") };
                    text.push_str(&part);
                    parts += 1;
                }
            }
            assert!(text == long && parts == 3, "{parts} parts");
        }
    }
}
