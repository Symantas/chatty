// Copyright (c) 2026 Symantas. Free for noncommercial use: PolyForm Noncommercial 1.0.0. See the file LICENSE beside src/.

//! What can happen at a terminal.

use std::fmt;
use std::ops::{BitOr, BitOrAssign, Deref};

use zeroize::Zeroizing;

/// What came from the terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A key, pressed or (on Windows) let go.
    Key(KeyEvent),
    /// The mouse, if your program asked the terminal to tell of it.
    Mouse(MouseEvent),
    /// Pasted, if the terminal says so ("bracketed paste").
    Paste(Pasted),
    /// The terminal's window is the one in use now, if your program asked the terminal to tell of that.
    FocusGained,
    /// It no longer is.
    FocusLost,
    /// The terminal has another size now: columns and rows.
    Resize(u16, u16),
}

impl Event {
    /// The key, if it is one.
    pub fn as_key_event(&self) -> Option<KeyEvent> {
        match self {
            Event::Key(key) => Some(*key),
            _ => None,
        }
    }
}

/// A pasted text. It wipes itself when dropped, and does not show itself with `{:?}`.
#[derive(Clone, PartialEq, Eq)]
pub struct Pasted(Zeroizing<String>);

impl From<String> for Pasted {
    fn from(text: String) -> Pasted {
        Pasted(Zeroizing::new(text))
    }
}

impl From<&str> for Pasted {
    fn from(text: &str) -> Pasted {
        text.to_owned().into()
    }
}

impl Deref for Pasted {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Pasted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pasted({} bytes)", self.0.len())
    }
}

/// A key, and those held with it. It does not wipe itself, and `{:?}` shows its character.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyEvent {
    /// Which key.
    pub code: KeyCode,
    /// What was held down with it.
    pub modifiers: KeyModifiers,
    /// Whether it was pressed or let go.
    pub kind: KeyEventKind,
}

impl KeyEvent {
    /// This key, pressed.
    pub const fn new(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
        KeyEvent { code, modifiers, kind: KeyEventKind::Press }
    }
}

/// Which key it was, or what it typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(missing_docs)] // named as on the keyboard
pub enum KeyCode {
    /// A character. With Control it is the key's own: `c` for Ctrl-C.
    Char(char),
    Enter,
    Tab,
    /// Shift and Tab.
    BackTab,
    Backspace,
    Delete,
    Insert,
    Esc,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    /// F1 is `F(1)`.
    F(u8),
}

/// Whether a key was pressed or let go.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyEventKind {
    /// Pressed, or held down so that it repeats.
    Press,
    /// Let go. Only Windows tells of this. (Don't have a terminal report it with kitty's keyboard protocol: that is not
    /// understood here, and would count as pressed.)
    Release,
}

/// Keys held down with another.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyModifiers(u8);

impl KeyModifiers {
    /// None of them.
    pub const NONE: KeyModifiers = KeyModifiers(0);
    /// Shift.
    pub const SHIFT: KeyModifiers = KeyModifiers(1);
    /// Alt.
    pub const ALT: KeyModifiers = KeyModifiers(2);
    /// Control. (On Windows, AltGr is this and Alt together.)
    pub const CONTROL: KeyModifiers = KeyModifiers(4);

    /// As terminals write them: one more than the sum of 1, 2 and 4 for these (and more, for others).
    pub(crate) fn from_terminal(number: u32) -> KeyModifiers {
        KeyModifiers((number.saturating_sub(1) & 7) as u8)
    }

    /// Whether none is held.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether all of `other` are held.
    pub const fn contains(self, other: KeyModifiers) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether any of `other` is held.
    pub const fn intersects(self, other: KeyModifiers) -> bool {
        self.0 & other.0 != 0
    }

    /// These and `other`.
    pub const fn union(self, other: KeyModifiers) -> KeyModifiers {
        KeyModifiers(self.0 | other.0)
    }

    /// These without `other`.
    pub const fn difference(self, other: KeyModifiers) -> KeyModifiers {
        KeyModifiers(self.0 & !other.0)
    }

    /// Take `other` out of these.
    pub fn remove(&mut self, other: KeyModifiers) {
        *self = self.difference(other);
    }
}

impl BitOr for KeyModifiers {
    type Output = KeyModifiers;

    fn bitor(self, other: KeyModifiers) -> KeyModifiers {
        self.union(other)
    }
}

impl BitOrAssign for KeyModifiers {
    fn bitor_assign(&mut self, other: KeyModifiers) {
        *self = self.union(other);
    }
}

/// What the mouse did, and where. `column` and `row` count from 0, at the top left.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(missing_docs)] // said above
pub struct MouseEvent {
    pub kind: MouseEventKind,
    pub column: u16,
    pub row: u16,
    pub modifiers: KeyModifiers,
}

/// What the mouse did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(missing_docs)] // they say it themselves
pub enum MouseEventKind {
    Down(MouseButton),
    Up(MouseButton),
    /// Moved with this button down.
    Drag(MouseButton),
    /// Moved with none down.
    Moved,
    ScrollUp,
    ScrollDown,
    ScrollLeft,
    ScrollRight,
}

/// A button of the mouse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[allow(missing_docs)] // they say it themselves
pub enum MouseButton {
    Left,
    Right,
    Middle,
}
