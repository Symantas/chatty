// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What you type into. Its text lies in one place from the start and never moves, so that wiping it wipes all of it.

use secret_input::{KeyCode, KeyEvent, KeyModifiers};
use zeroize::{Zeroize, Zeroizing};

/// The longest text in a field, in bytes: a passphrase, an invite code, or a few bridges.
pub const MAX_FIELD: usize = 4096;

pub struct Field {
    text: Zeroizing<String>,
    /// In bytes, always between two characters.
    cursor: usize,
    /// Shown as dots.
    pub secret: bool,
    most: usize,
}

impl Field {
    pub fn plain() -> Field {
        Field::new(false, MAX_FIELD)
    }

    /// For a passphrase of at most `most` bytes.
    pub fn secret(most: usize) -> Field {
        Field::new(true, most.min(MAX_FIELD))
    }

    fn new(secret: bool, most: usize) -> Field {
        Field { text: Zeroizing::new(String::with_capacity(MAX_FIELD)), cursor: 0, secret, most }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn clear(&mut self) {
        self.text.zeroize(); // (the room for it stays)
        self.cursor = 0;
    }

    pub fn set(&mut self, text: &str) {
        self.clear();
        self.insert(text);
    }

    /// False if it does not fit: then nothing of it is there.
    pub fn insert(&mut self, text: &str) -> bool {
        if self.text.len() + text.len() > self.most {
            return false;
        }
        self.text.insert_str(self.cursor, text);
        self.cursor += text.len();
        true
    }

    fn before(&self) -> usize {
        self.text[..self.cursor].chars().next_back().map_or(0, char::len_utf8)
    }

    fn after(&self) -> usize {
        self.text[self.cursor..].chars().next().map_or(0, char::len_utf8)
    }

    fn cut(&mut self, from: usize, to: usize) {
        let left = self.text.len() - (to - from);
        self.text.replace_range(from..to, "");
        // What moved up leaves its last bytes behind the end. They are wiped by filling the room once.
        let filler = to - from;
        for _ in 0..filler {
            self.text.push('\0');
        }
        self.text.truncate(left);
        self.cursor = from;
    }

    /// Whether the key was for the field.
    pub fn key(&mut self, key: &KeyEvent) -> bool {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('u') if control => self.clear(),
            KeyCode::Char('a') if control => self.cursor = 0,
            KeyCode::Char('e') if control => self.cursor = self.text.len(),
            KeyCode::Char(c) if !control && !key.modifiers.contains(KeyModifiers::ALT) => {
                return self.insert(c.encode_utf8(&mut [0; 4]));
            }
            KeyCode::Backspace => self.cut(self.cursor - self.before(), self.cursor),
            KeyCode::Delete => self.cut(self.cursor, self.cursor + self.after()),
            KeyCode::Left => self.cursor -= self.before(),
            KeyCode::Right => self.cursor += self.after(),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.text.len(),
            _ => return false,
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(field: &mut Field, code: KeyCode) -> bool {
        field.key(&KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn a_field_never_moves_and_keeps_nothing_that_was_cut() {
        let mut field = Field::secret(16);
        let place = field.text.as_ptr();
        "žą🎲ab".chars().for_each(|c| assert!(press(&mut field, KeyCode::Char(c))));
        press(&mut field, KeyCode::Left);
        press(&mut field, KeyCode::Left);
        press(&mut field, KeyCode::Backspace);
        assert_eq!((field.text(), field.cursor()), ("žąab", 4));
        press(&mut field, KeyCode::Home);
        press(&mut field, KeyCode::Backspace);
        press(&mut field, KeyCode::Delete);
        assert_eq!(field.text(), "ąab");
        assert!(!field.insert("0123456789abc") && field.text() == "ąab", "too long: nothing of it");
        press(&mut field, KeyCode::End);
        press(&mut field, KeyCode::Right);
        press(&mut field, KeyCode::Delete);
        assert_eq!((field.text(), field.cursor()), ("ąab", 4));
        field.key(&KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert!(field.is_empty() && field.text.as_ptr() == place);
    }
}
