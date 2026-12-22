// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! How Chatty's full-screen windows look: the few colours, and the pieces drawn with them.
//!
//! Four neutrals and two colours, each with one meaning. `LIME` is you: your
//! key, your words, your next step. `VIOLET` is your friends. `ALARM` appears
//! only when something is wrong.
//!
//! A cell of the terminal is also two square pixels, one above the other, drawn
//! with a half block: that is what the rings (`rings`), the switches and the
//! large digits are made of. Everything is drawn in 24-bit colour and, at the
//! end, brought down to what the terminal can show ([`Depth`]).

use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier, Style};
use unicode_width::UnicodeWidthChar;

pub type Rgb = (u8, u8, u8);

pub const INK: Rgb = (0x08, 0x09, 0x0b);
pub const FIELD: Rgb = (0x14, 0x16, 0x1a);
/// What lies over the rest: a menu.
pub const PANEL: Rgb = (0x1d, 0x20, 0x26);
/// What is there to press, but not the next step.
pub const SLATE: Rgb = (0x2a, 0x2e, 0x34);
/// The same, with the mouse on it.
pub const HOVER: Rgb = (0x3d, 0x43, 0x4c);
pub const ASH: Rgb = (0x86, 0x8b, 0x93);
pub const BONE: Rgb = (0xec, 0xee, 0xf0);
pub const LIME: Rgb = (0xc8, 0xff, 0x2e);
pub const VIOLET: Rgb = (0x9a, 0x86, 0xff);
pub const ALARM: Rgb = (0xff, 0x5c, 0x47);

pub fn color(c: Rgb) -> Color {
    Color::Rgb(c.0, c.1, c.2)
}

/// Text in `c` on the background.
pub fn ink(c: Rgb) -> Style {
    Style::default().fg(color(c)).bg(color(INK))
}

pub fn bold(c: Rgb) -> Style {
    ink(c).add_modifier(Modifier::BOLD)
}

pub fn mix(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    let part = |p: u8, q: u8| (f32::from(p) + (f32::from(q) - f32::from(p)) * t).round() as u8;
    (part(a.0, b.0), part(a.1, b.1), part(a.2, b.2))
}

/// How many colours the terminal shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    /// 24-bit colour: the rings are drawn only here.
    Full,
    /// The 256 colours of older terminals.
    Few,
    /// Told not to use colour (NO_COLOR).
    None,
}

/// What this terminal can show, from what it says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ability {
    pub depth: Depth,
    /// Its font surely has the braille patterns, which the finest dust is drawn
    /// with. (The older Windows console shows boxes instead.)
    pub braille: bool,
}

impl Ability {
    pub fn here() -> Ability {
        Self::of(cfg!(windows), |name| std::env::var(name).ok().filter(|v| !v.is_empty()))
    }

    fn of(windows: bool, var: impl Fn(&str) -> Option<String>) -> Ability {
        let new_windows_terminal = var("WT_SESSION").is_some();
        let full = windows // every console since Windows 10
            || new_windows_terminal
            || var("COLORTERM").is_some_and(|v| v == "truecolor" || v == "24bit")
            || var("TERM").is_some_and(|v| v.ends_with("-direct"));
        let depth = match (var("NO_COLOR"), full) {
            (Some(_), _) => Depth::None,
            (None, true) => Depth::Full,
            (None, false) => Depth::Few,
        };
        Ability { depth, braille: !windows || new_windows_terminal }
    }
}

/// Bring what was drawn down to the colours the terminal has.
pub fn finish(buf: &mut Buffer, depth: Depth) {
    if depth == Depth::Full {
        return;
    }
    for cell in &mut buf.content {
        let (fg, bg) = (cell.fg, cell.bg);
        if depth == Depth::None {
            // Without colour, what is chosen shows as reversed, and pixels are there or not.
            if cell.symbol() == "▀" {
                let lit = |c: Color| matches!(c, Color::Rgb(r, g, b) if u32::from(r) + u32::from(g) + u32::from(b) > 330);
                cell.set_symbol(match (lit(fg), lit(bg)) {
                    (true, true) => "█",
                    (true, false) => "▀",
                    (false, true) => "▄",
                    (false, false) => " ",
                });
            } else if bg == color(LIME) {
                cell.modifier |= Modifier::REVERSED;
            }
            (cell.fg, cell.bg) = (Color::Reset, Color::Reset);
        } else {
            // The background stays the terminal's own: its black is close to ours.
            (cell.fg, cell.bg) = (few(fg), if bg == color(INK) { Color::Reset } else { few(bg) });
        }
    }
}

/// The closest of the 256 colours: from the 6x6x6 cube, or the greys.
fn few(c: Color) -> Color {
    let Color::Rgb(r, g, b) = c else { return c };
    const STEPS: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let nearest = |v: u8| (0..6).min_by_key(|i| STEPS[*i].abs_diff(v)).unwrap_or(0);
    let distance = |(x, y, z): Rgb| {
        let d = |p: u8, q: u8| u32::from(p.abs_diff(q)).pow(2);
        d(x, r) + d(y, g) + d(z, b)
    };
    let cube = [nearest(r), nearest(g), nearest(b)];
    let grey = ((u32::from(r) + u32::from(g) + u32::from(b)) / 3).saturating_sub(3) / 10;
    let grey = grey.min(23) as u8;
    let level = 8 + 10 * grey;
    if distance((level, level, level)) < distance((STEPS[cube[0]], STEPS[cube[1]], STEPS[cube[2]])) {
        Color::Indexed(232 + grey)
    } else {
        Color::Indexed((16 + 36 * cube[0] + 6 * cube[1] + cube[2]) as u8)
    }
}

/// Something to draw on: cells, and square pixels (two to a cell). What falls outside is left out.
pub struct Canvas<'a> {
    pub buf: &'a mut Buffer,
}

impl Canvas<'_> {
    /// Everything in the background colour, and empty.
    pub fn clear(&mut self) {
        let area = self.buf.area;
        self.buf.reset();
        self.buf.set_style(area, ink(BONE));
    }

    fn has(&self, x: i32, y: i32) -> bool {
        let a = self.buf.area;
        x >= i32::from(a.x) && y >= i32::from(a.y) && x < i32::from(a.right()) && y < i32::from(a.bottom())
    }

    /// One square pixel; `y` counts half cells.
    pub fn pixel(&mut self, x: i32, y: i32, c: Rgb) {
        let row = y.div_euclid(2);
        if !self.has(x, row) {
            return;
        }
        let cell = &mut self.buf[(x as u16, row as u16)];
        let (top, bottom) = if cell.symbol() == "▀" { (cell.fg, cell.bg) } else { (cell.bg, cell.bg) };
        let (top, bottom) = if y.rem_euclid(2) == 0 { (color(c), bottom) } else { (top, color(c)) };
        cell.set_symbol("▀");
        (cell.fg, cell.bg, cell.modifier) = (top, bottom, Modifier::empty());
    }

    /// A block of pixels.
    pub fn block(&mut self, x: i32, y: i32, width: i32, height: i32, c: Rgb) {
        for j in y..y + height {
            for i in x..x + width {
                self.pixel(i, j, c);
            }
        }
    }

    /// Text, without wrapping; returns the column after it.
    pub fn text(&mut self, x: i32, y: i32, text: &str, style: Style) -> i32 {
        let mut x = x;
        let (mut last, mut marks) = (None, 0);
        for c in text.chars() {
            let width = c.width().unwrap_or(0) as i32;
            if width == 0 {
                // An accent of its own goes with the letter before it. A letter needs three
                // at most: more would only be drawn over the rows around it.
                if let (Some(at), true, true) = (last, marks < 3, joins_the_cell(c)) {
                    marks += 1;
                    let cell: &mut ratatui::buffer::Cell = &mut self.buf[at];
                    let with = format!("{}{c}", cell.symbol());
                    cell.set_symbol(&with);
                }
                continue;
            }
            (last, marks) = (None, 0);
            if self.has(x, y) && self.has(x + width - 1, y) {
                self.buf[(x as u16, y as u16)].set_char(c).set_style(style);
                last = Some((x as u16, y as u16));
                if width == 2 {
                    self.buf[(x as u16 + 1, y as u16)].set_symbol("").set_style(style);
                }
            }
            x += width;
        }
        x
    }

    /// Text of at most `width` columns to a row, broken at spaces; returns the row after it.
    pub fn paragraph(&mut self, x: i32, y: i32, width: usize, text: &str, style: Style) -> i32 {
        let rows = wrap_words(text, width);
        for (i, row) in rows.iter().enumerate() {
            self.text(x, y + i as i32, row, style);
        }
        y + rows.len() as i32
    }

    /// The box you type in: `width` columns, a cell high and half a cell of room above and below.
    pub fn field(&mut self, x: i32, y: i32, width: i32) {
        self.block(x, y * 2 - 1, width, 4, FIELD);
    }

    /// A button: `lit` is how much it is the one Enter presses (0 to 1), `over` whether the
    /// mouse is on it. Returns the column after it.
    pub fn button(&mut self, x: i32, y: i32, text: &str, lit: f32, over: bool) -> i32 {
        let width = columns(text) as i32 + 6;
        let (back, front) = (if over { HOVER } else { SLATE }, if lit > 0.5 { INK } else { BONE });
        let back = mix(back, if over { mix(LIME, BONE, 0.35) } else { LIME }, lit);
        self.block(x, y * 2 - 1, width, 4, back);
        for i in x..x + width {
            self.text(i, y, " ", Style::default().bg(color(back)));
        }
        let style = Style::default().fg(color(front)).bg(color(back));
        self.text(x + 3, y, text, if lit > 0.5 { style.add_modifier(Modifier::BOLD) } else { style });
        x + width
    }

    /// An on-off switch, and its state in words; `slid` is how far its knob is (1: on).
    pub fn switch(&mut self, x: i32, y: i32, on: bool, slid: f32) {
        self.block(x, y * 2, 5, 2, mix(SLATE, LIME, slid));
        self.block(x + (slid * 3.0).round() as i32, y * 2, 2, 2, mix(ASH, BONE, slid));
        self.text(x + 7, y, if on { "on" } else { "off" }, ink(if on { LIME } else { ASH }));
    }

    /// The bar that marks where you are, `height` cells high.
    pub fn marker(&mut self, x: i32, y: i32, height: i32) {
        self.block(x, y * 2, 1, height * 2, LIME);
    }

    /// Hexadecimal digits, each 4 by 7 pixels: large enough to read out loud from.
    pub fn digits(&mut self, x: i32, y: i32, text: &str, c: Rgb) {
        for (n, digit) in text.chars().filter_map(|d| d.to_digit(16)).enumerate() {
            for (row, bits) in DIGITS[digit as usize].iter().enumerate() {
                for column in 0..4 {
                    if bits & (0b1000 >> column) != 0 {
                        self.pixel(x + n as i32 * 5 + column, y + row as i32, c);
                    }
                }
            }
        }
    }
}

const DIGITS: [[u8; 7]; 16] = [
    [0b0110, 0b1001, 0b1001, 0b1001, 0b1001, 0b1001, 0b0110],
    [0b0010, 0b0110, 0b0010, 0b0010, 0b0010, 0b0010, 0b0111],
    [0b0110, 0b1001, 0b0001, 0b0010, 0b0100, 0b1000, 0b1111],
    [0b1110, 0b0001, 0b0001, 0b0110, 0b0001, 0b0001, 0b1110],
    [0b1001, 0b1001, 0b1001, 0b1111, 0b0001, 0b0001, 0b0001],
    [0b1111, 0b1000, 0b1000, 0b1110, 0b0001, 0b0001, 0b1110],
    [0b0110, 0b1000, 0b1000, 0b1110, 0b1001, 0b1001, 0b0110],
    [0b1111, 0b0001, 0b0001, 0b0010, 0b0010, 0b0100, 0b0100],
    [0b0110, 0b1001, 0b1001, 0b0110, 0b1001, 0b1001, 0b0110],
    [0b0110, 0b1001, 0b1001, 0b0111, 0b0001, 0b0001, 0b0110],
    [0b0000, 0b0000, 0b0110, 0b0001, 0b0111, 0b1001, 0b0111],
    [0b1000, 0b1000, 0b1110, 0b1001, 0b1001, 0b1001, 0b1110],
    [0b0000, 0b0000, 0b0110, 0b1001, 0b1000, 0b1001, 0b0110],
    [0b0001, 0b0001, 0b0111, 0b1001, 0b1001, 0b1001, 0b0111],
    [0b0000, 0b0000, 0b0110, 0b1001, 0b1111, 0b1000, 0b0110],
    [0b0011, 0b0100, 0b1110, 0b0100, 0b0100, 0b0100, 0b0100],
];

/// How many columns `text` takes.
pub fn columns(text: &str) -> usize {
    text.chars().map(|c| c.width().unwrap_or(0)).sum()
}

/// Whether `c`, which has no width, is drawn with the character before it: an accent, or
/// Persian's non-joiner. Not what makes one emoji of several: terminals disagree on how wide
/// that one is, so they are shown side by side, each in cells of its own.
fn joins_the_cell(c: char) -> bool {
    use unicode_general_category::{get_general_category, GeneralCategory::*};
    let selector = matches!(c as u32, 0xFE00..=0xFE0F | 0xE0100..=0xE01EF);
    c == '\u{200c}' || (matches!(get_general_category(c), NonspacingMark | EnclosingMark) && !selector)
}

/// `text` in rows of at most `width` columns, broken at spaces; a longer word is cut.
pub fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut rows = Vec::new();
    for line in text.split('\n') {
        let mut row = String::new();
        let mut used = 0;
        for word in line.split_inclusive(' ') {
            let wide = columns(word.trim_end_matches(' '));
            if used > 0 && used + wide > width {
                rows.push(std::mem::take(&mut row).trim_end().to_owned());
                used = 0;
            }
            for c in word.chars() {
                let w = c.width().unwrap_or(0);
                if used + w > width {
                    if c == ' ' {
                        continue; // a space at the end of a full row
                    }
                    rows.push(std::mem::take(&mut row));
                    used = 0;
                }
                row.push(c);
                used += w;
            }
        }
        rows.push(row.trim_end().to_owned());
    }
    rows
}

/// The end of `text` that fits in `width` columns with the cursor after it, and the cursor's column.
pub fn tail(text: &[char], cursor: usize, width: usize) -> (String, usize) {
    let before: usize = text[..cursor].iter().map(|c| c.width().unwrap_or(0)).sum();
    let hidden = before.saturating_sub(width.saturating_sub(1));
    let (mut skipped, mut start) = (0, 0);
    while skipped < hidden && start < cursor {
        skipped += text[start].width().unwrap_or(0);
        start += 1;
    }
    let mut used = 0;
    let shown = text[start..]
        .iter()
        .take_while(|c| {
            used += c.width().unwrap_or(0);
            used <= width
        })
        .collect();
    (shown, before - skipped)
}

/// Write what was drawn to a file, as JSON: [column, row, text, colour, background, bold] of each cell.
/// `CHATTY_DRAW=folder cargo test draw_the` draws every window there, to look at.
#[cfg(test)]
pub fn save(buf: &Buffer, path: &std::path::Path) {
    let name = |c: Color| match c {
        Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
        _ => "#ff00ff".into(),
    };
    let cells: Vec<_> = (0..buf.area.height)
        .flat_map(|y| (0..buf.area.width).map(move |x| (x, y)))
        .map(|at| {
            let cell = &buf[at];
            serde_json::json!([at.0, at.1, cell.symbol(), name(cell.fg), name(cell.bg), cell.modifier.contains(Modifier::BOLD)])
        })
        .collect();
    std::fs::write(path, serde_json::to_vec(&cells).unwrap()).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::layout::Rect;

    #[test]
    fn what_a_terminal_can_show_is_read_from_its_variables() {
        let of =
            |windows, vars: &[(&str, &str)]| Ability::of(windows, |name| vars.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string()));
        assert_eq!(of(false, &[("TERM", "xterm-256color")]), Ability { depth: Depth::Few, braille: true });
        assert_eq!(of(false, &[("COLORTERM", "truecolor")]), Ability { depth: Depth::Full, braille: true });
        assert_eq!(of(true, &[]), Ability { depth: Depth::Full, braille: false });
        assert_eq!(of(true, &[("WT_SESSION", "x")]), Ability { depth: Depth::Full, braille: true });
        assert_eq!(of(true, &[("NO_COLOR", "1")]).depth, Depth::None);
    }

    #[test]
    fn colours_come_down_to_what_there_is() {
        assert_eq!(few(Color::Rgb(255, 255, 255)), Color::Indexed(231));
        assert_eq!(few(Color::Rgb(8, 8, 8)), Color::Indexed(232));
        assert_eq!(few(color(LIME)), Color::Indexed(190));
        let mut buf = Buffer::empty(Rect::new(0, 0, 12, 3));
        let mut canvas = Canvas { buf: &mut buf };
        canvas.clear();
        canvas.button(0, 1, "Go", 1.0, false);
        finish(&mut buf, Depth::None);
        assert!(buf.content.iter().all(|c| c.fg == Color::Reset && c.bg == Color::Reset));
        assert!(buf[(3, 1)].modifier.contains(Modifier::REVERSED), "the chosen button still shows");
    }

    #[test]
    fn words_wrap_and_long_ones_are_cut() {
        assert_eq!(wrap_words("yes! the usual place", 10), ["yes! the", "usual", "place"]);
        assert_eq!(wrap_words("abcdefgh", 3), ["abc", "def", "gh"]);
        assert_eq!(wrap_words("a\n\nb", 9), ["a", "", "b"]);
        assert_eq!(wrap_words("日本語", 4), ["日本", "語"]);
        assert_eq!(wrap_words("", 9), [""]);
    }

    #[test]
    fn an_accent_of_its_own_stays_on_its_letter() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 8, 1));
        let mut canvas = Canvas { buf: &mut buf };
        // Lithuanian ė̃ has no character of its own; and a pile of accents is cut.
        let end = canvas.text(0, 0, &format!("e\u{307}\u{303}x{}y", "\u{301}".repeat(50)), ink(BONE));
        assert_eq!(end, 3);
        assert_eq!((buf[(0, 0)].symbol(), buf[(1, 0)].symbol()), ("e\u{307}\u{303}", "x\u{301}\u{301}\u{301}"));
        assert_eq!(buf[(2, 0)].symbol(), "y");
        // One with no letter before it is left out, also where the letter was outside the window.
        let mut canvas = Canvas { buf: &mut buf };
        canvas.text(-1, 0, "a\u{301}b", ink(BONE));
        assert_eq!(buf[(0, 0)].symbol(), "b");
    }

    #[test]
    fn typing_shows_the_end_with_the_cursor_in_view() {
        let text: Vec<char> = "hello world".chars().collect();
        assert_eq!(tail(&text, 11, 20), ("hello world".into(), 11));
        assert_eq!(tail(&text, 11, 6), ("world".into(), 5));
        assert_eq!(tail(&text, 0, 5), ("hello".into(), 0));
    }

    #[test]
    fn drawing_outside_the_window_is_left_out() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 4, 2));
        let mut canvas = Canvas { buf: &mut buf };
        canvas.block(-3, -3, 20, 20, LIME);
        canvas.text(2, 0, "日本", ink(BONE));
        canvas.digits(2, 1, "0f", BONE);
        canvas.text(0, 9, "x", ink(BONE));
        assert_eq!(buf[(2, 0)].symbol(), "日");
    }
}
