// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What Chatty's own window shows, and what happens in it: the words that the part with your keys and the window
//! part share.
//!
//! The part with your keys lays out each picture as a list of [`Shape`]s and sends it whole. The window part turns that into
//! pixels, and tells what you typed and clicked. It knows of no chat, friend or button, only of shapes and places.
//!
//! All lengths are in points: a point is a pixel on a screen that is not scaled up. Places count from the top left.

use secret_input::KeyEvent;
use zeroize::Zeroizing;

use crate::look::Rgb;

#[cfg(any(target_os = "linux", windows))]
pub mod desk;
pub mod draw;
pub mod text;
#[cfg(windows)]
pub mod windows;

/// The colours of the window. Each has one meaning.
pub mod colors {
    use super::Rgb;

    /// Behind everything, and in what you type into.
    pub const GROUND: Rgb = (0x15, 0x18, 0x1c);
    /// Behind a chat, or a page.
    pub const PANEL: Rgb = (0x1c, 0x20, 0x25);
    /// What a friend wrote, what is chosen in a list, and a button that is not the next step.
    pub const RAISED: Rgb = (0x2a, 0x30, 0x37);
    /// Behind settings that belong together.
    pub const CARD: Rgb = (0x25, 0x2a, 0x30);
    pub const LINE: Rgb = (0x37, 0x3e, 0x47);
    /// Around what you type into.
    pub const EDGE: Rgb = (0x72, 0x7c, 0x88);
    pub const TEXT: Rgb = (0xf1, 0xf4, 0xf7);
    pub const QUIET: Rgb = (0x9a, 0xa5, 0xb1);
    /// Behind what you wrote, the one button that is the next step, and a switch that is on.
    pub const YOU: Rgb = (0x2b, 0x64, 0xc2);
    /// The same with the mouse on it.
    pub const YOU_OVER: Rgb = (0x37, 0x72, 0xd3);
    /// Behind what an icon does, while the mouse is on it.
    pub const TIP: Rgb = (0x3b, 0x44, 0x4f);
    /// The letter on a face, and whether they are there.
    pub const ON_FACE: Rgb = (0xff, 0xff, 0xff);
    pub const HERE: Rgb = (0x4c, 0xc3, 0x7a);
    /// A word that you can click.
    pub const YOU_WORD: Rgb = (0x7f, 0xb4, 0xf5);
    /// On top of [`YOU_WORD`], and the letter on a ring.
    pub const INK: Rgb = (0x14, 0x21, 0x2b);
    /// Only for what is wrong, or can't be undone.
    pub const DANGER: Rgb = (0x4a, 0x2f, 0x2d);
    pub const DANGER_WORD: Rgb = (0xf2, 0x9a, 0x90);
}

/// The most shapes in a picture, and bytes in one text of it. A picture with more is refused.
pub const MAX_SHAPES: usize = 4096;
pub const MAX_TEXT: usize = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Area {
    pub x: i16,
    pub y: i16,
    pub width: u16,
    pub height: u16,
}

impl Area {
    pub fn holds(self, x: i16, y: i16) -> bool {
        let within = |at: i16, from: i16, length: u16| {
            let (at, from) = (i32::from(at), i32::from(from));
            at >= from && at < from + i32::from(length)
        };
        within(x, self.x, self.width) && within(y, self.y, self.height)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weight {
    Regular,
    Bold,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Plus,
    Settings,
    Lock,
    More,
    Attach,
    Send,
    Back,
    Tick,
    /// A small arrow down, beside a choice.
    Down,
}

/// One thing in a picture. Later ones lie over earlier ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// `radius` rounds the corners: top left, top right, bottom right, bottom left.
    Fill {
        area: Area,
        radius: [u8; 4],
        color: Rgb,
    },
    /// The line of a rounded box, one point wide, inside `area`.
    Outline {
        area: Area,
        radius: u8,
        color: Rgb,
    },
    /// One line of text. `y` is its baseline. Nothing of it shows outside `within`.
    Text {
        x: i16,
        y: i16,
        size: u8,
        weight: Weight,
        color: Rgb,
        within: Area,
        text: Zeroizing<String>,
    },
    Icon {
        area: Area,
        icon: Icon,
        color: Rgb,
    },
    /// The ring of a key (see [`crate::rings`]), from its eight bytes: its outline, filled like a seal of wax.
    Ring {
        area: Area,
        seed: [u8; 8],
        color: Rgb,
        /// The colour of the lines cut into a large one. None: a small one, with a letter over it.
        lines: Option<Rgb>,
    },
    /// Where the next letter goes. The window has it blink.
    Cursor {
        x: i16,
        y: i16,
        height: u8,
    },
}

/// All that the window shows, laid out for a window of this size.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Picture {
    pub number: u32,
    pub width: u16,
    pub height: u16,
    pub shapes: Vec<Shape>,
    /// Who gets a file picked or dropped while this picture is shown. None: nobody, so a drop is refused.
    pub files: Option<FilesTo>,
    /// A page without the chats beside it: how high a small window has to be to show all of it. None: the chats, in a large one.
    /// A wish: the window part heeds it as far as the screen has room, and not in a window that fills the screen.
    pub alone: Option<u16>,
}

/// Where a file would go. The window part keeps it as it was when its question opened, whatever is shown since.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesTo {
    /// The key holder's number for the chat. It comes back with the file.
    pub chat: u32,
    /// Who the question names. At most [`MAX_TEXT`] bytes.
    pub name: Zeroizing<String>,
    /// Where the question goes. A wish: the window part moves or enlarges it until all of it is seen.
    pub strip: Area,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pointer {
    Moved,
    Pressed,
    Released,
    /// Up is positive, in points.
    Wheel(i16),
    Left,
}

/// From the part with your keys to the window part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToWindow {
    Show(Picture),
    /// Forget the picture, its pixels, the letters drawn and all keys that wait, then say [`FromWindow::Wiped`].
    /// No other wipe and no picture comes before that.
    Wipe,
    /// The button for files was used: let the person pick one, for the `files` of the picture on the screen.
    /// Heeded only within a second of a click or key, and never while a file is being picked or asked about.
    PickFile,
    /// Put this on the clipboard, out of its history, and take it away after five minutes.
    Copy(Zeroizing<String>),
    /// Is it still there? It answers [`FromWindow::Alive`].
    Alive,
}

/// From the window part to the part with your keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FromWindow {
    /// First of all, and after each change. `width` and `height` in points.
    Size {
        width: u16,
        height: u16,
    },
    /// A key that writes nothing, or one with Ctrl. Letters come as `Typed`.
    Key(KeyEvent),
    /// What was typed, as the keyboard means it: after AltGr and dead keys.
    Typed(Zeroizing<String>),
    /// Only when you paste.
    Pasted(Zeroizing<String>),
    Pointer {
        what: Pointer,
        x: i16,
        y: i16,
    },
    /// Whether the window is in front.
    Front(bool),
    /// You closed the window.
    Closed,
    /// The picture with this number is on the screen.
    Shown(u32),
    Wiped,
    Alive,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_area_holds_its_first_point_and_not_the_one_after_its_last() {
        let area = Area { x: -2, y: 3, width: 4, height: 1 };
        assert!(area.holds(-2, 3) && area.holds(1, 3));
        assert!(!area.holds(2, 3) && !area.holds(-3, 3) && !area.holds(0, 4));
        assert!(Area { x: i16::MAX, y: 0, width: u16::MAX, height: 1 }.holds(i16::MAX, 0));
    }
}
