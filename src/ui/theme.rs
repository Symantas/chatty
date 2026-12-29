// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Every measure of Chatty's own window, in one place. Its colours are in [`crate::surface::colors`].
//!
//! Lengths are in points. Rules behind them: what belongs together stands close, and space, not lines or boxes, tells groups
//! apart. Only what you can click is blue. One filled button on a page at most.

use crate::look::Rgb;

/// Text: size, and how far its lines are apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Type {
    pub size: u8,
    pub line: i32,
}

/// What you read and write.
pub const BODY: Type = Type { size: 15, line: 21 };
/// Beside or under it.
pub const SMALL: Type = Type { size: 13, line: 19 };
/// When a message came.
pub const TIME: Type = Type { size: 12, line: 21 };
/// At the top of a page.
pub const TITLE: Type = Type { size: 16, line: 21 };
/// On a page that is alone in the window.
pub const HEAD: Type = Type { size: 22, line: 28 };
/// Numbers to read aloud.
pub const NUMBERS: Type = Type { size: 24, line: 32 };

/// The list of chats, and what is left of it in a narrow window: only the rings.
pub const SIDE: i32 = 244;
pub const SLIM: i32 = 56;
/// A narrower window than this gets the slim one.
pub const NARROW: i32 = 620;
/// The bar at the top, the line you write in, and a chat in the list.
pub const BAR: i32 = 56;
pub const ROW: i32 = 56;
/// Buttons and fields.
pub const BUTTON: i32 = 36;
pub const BUTTON_PAD: i32 = 16;
pub const WORD_PAD: i32 = 10;
pub const FIELD_PAD: i32 = 12;
pub const CORNER: u8 = 6;
pub const ICON: i32 = 20;
/// The room for the small arrow after a word that opens a menu.
pub const ARROW: i32 = 14;

/// The menu of a chat, or of a setting.
pub const MENU: i32 = 196;
pub const MENU_PAD: i32 = 4;
pub const MENU_CORNER: u8 = 8;
pub const MENU_ROW_CORNER: u8 = 4;

/// Rings: in the list, in a list to choose from, and alone on a page.
pub const RING: i32 = 34;
pub const RING_ROW: i32 = 30;
pub const RING_LARGE: i32 = 88;
/// The letter on one, for its width: 46 in a hundred.
pub const RING_LETTER: i32 = 46;

/// From the edge of the list, and of a chat.
pub const EDGE: i32 = 16;
pub const CHAT_EDGE: i32 = 20;
/// Where the text of a page starts, and how wide it is.
pub const PAGE_LEFT: i32 = 36;
pub const PAGE_RIGHT: i32 = 36;
pub const PAGE: i32 = 564;
/// A page that is alone in the window.
pub const ALONE: i32 = 340;
/// What is free around it, and the width of a window that shows no more than that.
pub const AROUND: i32 = 36;
pub const WINDOW_ALONE: i32 = ALONE + 2 * AROUND;
/// How high that window is, for something as high as this.
pub fn around(high: i32) -> u16 {
    (high + 2 * AROUND).clamp(0, u16::MAX.into()) as u16
}
/// The least that is left free around anything.
pub const LEAST: i32 = 12;
/// Between things that belong together, and between groups.
pub const NEAR: i32 = 6;
pub const GAP: i32 = 8;
pub const APART: i32 = 24;
/// A line of the settings, and of people to choose.
pub const SETTING: i32 = 38;
pub const PERSON: i32 = 46;

/// Bubbles.
pub const BUBBLE: i32 = 420;
pub const BUBBLE_X: i32 = 12;
pub const BUBBLE_Y: i32 = 7;
pub const ROUND: u8 = 12;
pub const TAIL: u8 = 3;
/// Between two of one person within a minute, and others.
pub const CLOSE: i32 = 2;
pub const SPACE: i32 = 12;
/// Above the newest message, and under it.
pub const CHAT_PAD: i32 = 16;
/// The line you write in grows to so many rows.
pub const WRITE_ROWS: i32 = 6;

/// Where the window asks about a file, over the line you write in.
pub const FILE_STRIP: i32 = 60;

pub const SWITCH: (i32, i32) = (40, 22);
pub const SWITCH_PAD: i32 = 3;
pub const CHECK: i32 = 20;
/// A turn of the wheel or a key, where a page is longer than the window.
pub const STEP: i32 = 60;

/// Behind a switch that is off.
pub const OFF: Rgb = (0x5b, 0x61, 0x67);
/// On what you wrote: when.
pub const YOU_TIME: Rgb = (0xb9, 0xc9, 0xd6);
/// Rings of friends and groups: dull, so that they tell people apart and shout at nobody.
pub const RINGS: [Rgb; 4] = [(0x8f, 0xab, 0xc0), (0xc9, 0x9a, 0xa0), (0x9a, 0x9c, 0x94), (0xc8, 0xb2, 0x7c)];
