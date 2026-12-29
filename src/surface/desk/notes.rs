// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the window part itself says, over the picture of the part with your keys: the question before a file is sent,
//! something to know, and why Chatty has ended. Only places and shapes: what a click does is for the [desk](super).

use zeroize::Zeroizing;

use super::super::text::{width, wrap};
use super::super::{colors, Area, Shape, Weight};
use crate::files::{human_size, Look};
use crate::look::Rgb;
use crate::protocol::{is_blank, printable};
use crate::ui::fit;
use crate::ui::theme::{Type, ALONE, BAR, BODY, BUTTON, BUTTON_PAD, CORNER, EDGE, GAP, HEAD, LEAST, MENU_CORNER, NEAR, SMALL, WORD_PAD};

/// The strip of a question is at least this wide, where the window is.
const STRIP: i32 = 360;
const STRIP_HIGH: i32 = 60;
const STRIP_LEFT: i32 = 20;
const STRIP_PAD: i32 = 11;
/// The least room for its words beside the buttons. With less, the buttons go under them.
const BESIDE: i32 = 200;
/// How wide something to know is, at most.
const NOTE: i32 = 420;
/// The most letters of a name that are looked at.
const NAME: usize = 400;

/// What a button says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Press {
    Yes,
    No,
    Close,
}

/// How its buttons look just now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lit {
    /// They can be used already.
    pub ready: bool,
    /// The mouse is on this one.
    pub over: Option<Press>,
    /// Enter presses this one, and Tab was used, so it is shown.
    pub keyed: Option<Press>,
}

/// Something of the window part's own, laid out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Laid {
    /// All of it. What is clicked in here goes to nobody else.
    pub area: Area,
    pub shapes: Vec<Shape>,
    pub buttons: Vec<(Area, Press)>,
}

impl Laid {
    pub fn button(&self, x: i16, y: i16) -> Option<Press> {
        self.buttons.iter().find(|(area, _)| area.holds(x, y)).map(|(_, press)| *press)
    }
}

/// How far the strip of a question is from the left, the right and the bottom of the window. So it keeps its place when the
/// window changes its size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    left: i32,
    right: i32,
    bottom: i32,
}

impl Place {
    /// Of what was wished for in a window of this size. (The wish may lie anywhere.)
    pub fn of(wish: Area, (w, h): (u16, u16)) -> Place {
        let (w, h) = (i32::from(w), i32::from(h));
        let left = i32::from(wish.x).clamp(0, w);
        let right = (i32::from(wish.x) + i32::from(wish.width)).clamp(left, w);
        let bottom = (i32::from(wish.y) + i32::from(wish.height)).clamp(0, h);
        Place { left, right: w - right, bottom: h - bottom }
    }
}

/// What a question is about.
#[derive(Clone, Copy, Debug)]
pub struct About<'a> {
    /// Who gets it.
    pub who: &'a str,
    pub file: &'a str,
    pub size: u64,
    pub look: &'a Look,
    /// Whether to say that a program can't answer it.
    pub not_so: bool,
}

fn area(x: i32, y: i32, w: i32, h: i32) -> Area {
    let place = |at: i32| at.clamp(i16::MIN.into(), i16::MAX.into()) as i16;
    let side = |long: i32| long.clamp(0, u16::MAX.into()) as u16;
    Area { x: place(x), y: place(y), width: side(w), height: side(h) }
}

fn wide(text: &str, kind: Type, weight: Weight) -> i32 {
    width(text, kind.size, weight).into()
}

fn lines(text: &str, kind: Type, weight: Weight, room: i32) -> Vec<Zeroizing<String>> {
    let room = room.clamp(1, u16::MAX.into()) as u16;
    wrap(text, kind.size, weight, room).into_iter().map(|line| Zeroizing::new(text[line].to_owned())).collect()
}

/// The first lines of a text, with dots where there are more.
fn first_lines(text: &str, kind: Type, room: i32, most: i32) -> Vec<Zeroizing<String>> {
    let mut all = lines(text, kind, Weight::Regular, room);
    let most = most.max(1) as usize;
    if all.len() > most {
        all.truncate(most);
        if let Some(last) = all.last_mut() {
            last.push_str(" …");
            *last = fit(last, kind.size, Weight::Regular, room).into();
        }
    }
    all
}

/// A name of somebody's choosing: nothing in it is invisible, begins a line, or turns the writing around.
fn plain(name: &str) -> Zeroizing<String> {
    let name = Zeroizing::new(printable(name, NAME));
    Zeroizing::new(name.chars().map(|c| if is_blank(c) { char::REPLACEMENT_CHARACTER } else { c }).collect())
}

/// A file's name in this much room. If it is cut then in the middle: its end says what it is.
fn cut(name: &str, room: i32) -> Zeroizing<String> {
    let fits = |text: &str| wide(text, BODY, Weight::Bold) <= room;
    if fits(name) {
        return Zeroizing::new(name.to_owned());
    }
    let ends: Vec<usize> = name.char_indices().map(|(at, _)| at).chain([name.len()]).collect();
    let letters = ends.len() - 1;
    let with = |kept: usize| {
        let (front, back) = (kept.div_ceil(2), kept / 2);
        Zeroizing::new(format!("{}…{}", &name[..ends[front]], &name[ends[letters - back]..]))
    };
    let (mut least, mut most) = (0, letters);
    while least < most {
        let middle = (least + most).div_ceil(2);
        if fits(&with(middle)) {
            least = middle;
        } else {
            most = middle - 1;
        }
    }
    with(least)
}

struct Sheet {
    laid: Laid,
    lit: Lit,
}

impl Sheet {
    fn new(area: Area, radius: u8, color: Rgb, lit: Lit) -> Sheet {
        let behind = Shape::Fill { area, radius: [radius; 4], color };
        Sheet { laid: Laid { area, shapes: vec![behind], buttons: vec![] }, lit }
    }

    /// Lines of text from `y` on, and where they end.
    fn text(&mut self, (x, y): (i32, i32), line: i32, kind: Type, weight: Weight, color: Rgb, lines: Vec<Zeroizing<String>>) -> i32 {
        let mut y = y;
        for text in lines {
            let base = area(x, y + line / 2 + i32::from(kind.size) / 3, 0, 0);
            self.laid.shapes.push(Shape::Text { x: base.x, y: base.y, size: kind.size, weight, color, within: self.laid.area, text });
            y += line;
        }
        y
    }

    fn button(&mut self, x: i32, y: i32, name: &str, main: bool, press: Press) {
        let (weight, pad) = if main { (Weight::Bold, BUTTON_PAD) } else { (Weight::Regular, WORD_PAD) };
        let place = area(x, y, wide(name, BODY, weight) + 2 * pad, BUTTON);
        let over = self.lit.over == Some(press) && self.lit.ready;
        let (behind, color) = match (main, self.lit.ready) {
            (true, true) => (Some(colors::YOU_WORD), colors::INK),
            (true, false) => (Some(colors::LINE), colors::QUIET),
            (false, _) => (over.then_some(colors::LINE), colors::YOU_WORD),
        };
        if let Some(color) = behind {
            self.laid.shapes.push(Shape::Fill { area: place, radius: [CORNER; 4], color });
        }
        if self.lit.keyed == Some(press) {
            let around = area(x - 2, y - 2, i32::from(place.width) + 4, BUTTON + 4);
            self.laid.shapes.push(Shape::Outline { area: around, radius: CORNER + 2, color: colors::YOU_WORD });
        }
        self.text((x + pad, y), BUTTON, BODY, weight, color, vec![Zeroizing::new(name.to_owned())]);
        self.laid.buttons.push((place, press));
    }
}

fn button_width(name: &str, main: bool) -> i32 {
    match main {
        true => wide(name, BODY, Weight::Bold) + 2 * BUTTON_PAD,
        false => wide(name, BODY, Weight::Regular) + 2 * WORD_PAD,
    }
}

/// The question whether to send a file, all of it inside the window. None: the window is too small for that.
pub fn question(about: About<'_>, place: Place, (w, h): (u16, u16), lit: Lit) -> Option<Laid> {
    let (w, h) = (i32::from(w), i32::from(h));
    let wished = w - place.right - place.left;
    // Where it isn't high enough for all the words, they get all the width there is.
    [wished.max(STRIP).min(w), w].into_iter().find_map(|wide| {
        let left = place.left.clamp(0, w - wide);
        strip(about, left, wide, h - place.bottom, h, lit)
    })
}

fn strip(about: About<'_>, left: i32, w: i32, bottom: i32, high: i32, lit: Lit) -> Option<Laid> {
    let size = match about.look {
        Look::Cleaned(_, size) => *size,
        _ => about.size,
    };
    let (what, yes) = match about.look {
        Look::Cleaned(..) => ("Place, date and camera are removed.", "Send file"),
        Look::NoPhoto => ("It may hold your name or your place.", "Send as it is"),
        Look::TooLarge => ("This photo is too large to remove place, date and camera.", "Send as it is"),
        Look::Unreadable => ("Place, date and camera can't be removed from it.", "Send as it is"),
    };
    let buttons = button_width("Cancel", false) + NEAR + button_width(yes, true);
    let beside = w - STRIP_LEFT - EDGE - buttons - LEAST;
    let under = beside < BESIDE;
    let room = if under { w - 2 * EDGE } else { beside };
    if room < buttons.min(BESIDE) {
        return None;
    }
    // Neither name can push the other, or the question itself, out of sight.
    let who = fit(&plain(about.who), BODY.size, Weight::Bold, room);
    let who = Zeroizing::new(who);
    let file = cut(&plain(about.file), 2 * room);
    let title = Zeroizing::new(format!("Send {} to {}?", *file, *who));
    let title = lines(&title, BODY, Weight::Bold, room);
    let how = if about.not_so { " Say yes with this computer's own mouse or keyboard." } else { "" };
    let what = lines(&format!("{}. {what}{how}", human_size(size)), SMALL, Weight::Regular, room);
    let words = (title.len() + what.len()) as i32 * SMALL.line;
    let tall = if under { STRIP_PAD + words + GAP + BUTTON + LEAST } else { (words + 2 * STRIP_PAD).max(STRIP_HIGH) };
    if tall > high {
        return None;
    }
    let top = (bottom - tall).clamp(0, high - tall);
    let mut sheet = Sheet::new(area(left, top, w, tall), 0, colors::RAISED, lit);
    let x = left + if under { EDGE } else { STRIP_LEFT };
    let y = sheet.text((x, top + STRIP_PAD), SMALL.line, BODY, Weight::Bold, colors::TEXT, title);
    let y = sheet.text((x, y), SMALL.line, SMALL, Weight::Regular, colors::QUIET, what);
    let y = if under { y + GAP } else { top + (tall - BUTTON) / 2 };
    let x = left + w - LEAST - buttons;
    sheet.button(x, y, "Cancel", false, Press::No);
    sheet.button(x + buttons - button_width(yes, true), y, yes, true, Press::Yes);
    Some(sheet.laid)
}

/// In place of a question that the window is too small for: over all of it, and it can't be answered with yes.
pub fn too_small((w, h): (u16, u16)) -> Laid {
    let (wide, high) = (i32::from(w), i32::from(h));
    let mut sheet = Sheet::new(area(0, 0, wide, high), 0, colors::RAISED, Lit::default());
    let room = wide - 2 * GAP;
    if room > 0 {
        let text = first_lines("Make the window larger to send the file, or press Esc.", SMALL, room, (high - 2 * GAP) / SMALL.line);
        sheet.text((GAP, GAP), SMALL.line, SMALL, Weight::Regular, colors::TEXT, text);
    }
    sheet.laid
}

/// Something to know, under the top bar and whatever ends at `under`. `more`: so many wait behind it. None: it goes by itself,
/// and has no button.
pub fn note(text: &str, more: Option<usize>, under: u16, (w, h): (u16, u16), lit: Lit) -> Laid {
    let (w, h) = (i32::from(w), i32::from(h));
    let wide = NOTE.min(w - 2 * LEAST).max(0);
    let room = wide - 2 * EDGE;
    if room <= 0 {
        return Laid::default();
    }
    let foot = if more.is_some() { GAP + BUTTON } else { 0 };
    let text = first_lines(text, BODY, room, (h - 2 * LEAST - foot) / BODY.line);
    let tall = 2 * LEAST + text.len() as i32 * BODY.line + foot;
    let (left, top) = (w - LEAST - wide, (BAR.max(under.into()) + GAP).min(h - tall).max(0));
    let color = if more.is_some() { colors::DANGER } else { colors::RAISED };
    let mut sheet = Sheet::new(area(left, top, wide, tall), MENU_CORNER, color, lit);
    let y = sheet.text((left + EDGE, top + LEAST), BODY.line, BODY, Weight::Regular, colors::TEXT, text);
    if let Some(more) = more {
        let close = button_width("Close", false);
        if more > 0 {
            let more = fit(&format!("{more} more"), SMALL.size, Weight::Regular, room - close);
            sheet.text((left + EDGE, y + GAP), BUTTON, SMALL, Weight::Regular, colors::TEXT, vec![more.into()]);
        }
        sheet.button(left + wide - EDGE - close + WORD_PAD, y + GAP, "Close", false, Press::Close);
    }
    sheet.laid
}

/// Chatty has ended, and why: over the whole window.
pub fn over(why: &str, (w, h): (u16, u16), lit: Lit) -> Laid {
    let (w, h) = (i32::from(w), i32::from(h));
    let mut sheet = Sheet::new(area(0, 0, w, h), 0, colors::GROUND, lit);
    let wide = (ALONE + 2 * BUTTON).min(w - 2 * LEAST);
    if wide <= 0 {
        return sheet.laid;
    }
    let least = HEAD.line + 2 * GAP + BUTTON + LEAST;
    let why = first_lines(why, BODY, wide, (h - 2 * LEAST - least) / BODY.line);
    let tall = least + why.len() as i32 * BODY.line;
    let (left, top) = ((w - wide) / 2, ((h - tall) / 2).max(0));
    let head = Zeroizing::new(fit("Chatty has ended", HEAD.size, Weight::Bold, wide));
    let y = sheet.text((left, top), HEAD.line, HEAD, Weight::Bold, colors::TEXT, vec![head]);
    let y = sheet.text((left, y + GAP), BODY.line, BODY, Weight::Regular, colors::TEXT, why);
    sheet.button(left, (y + LEAST).min(h - BUTTON).max(0), "Close", true, Press::Close);
    sheet.laid
}
