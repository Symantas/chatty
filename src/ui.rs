// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What Chatty's own window is made of: pages are laid out here as [`Shape`]s, and a click or key becomes an action.
//!
//! A page is a function: from what there is to show to a [`Sheet`]. Everything on it that can be used is a [`Spot`], with a
//! place, a name and an action, and both the mouse and the keyboard go by that list ([`Hands`]). So a button can't be there
//! for one and not for the other, and nothing a friend writes, which is only ever text, can become one.
//!
//! Nothing here draws a pixel, and nothing here knows of a chat: see `app::own` and `welcome::own` for the pages.

use secret_input::{KeyCode, KeyEvent, KeyModifiers};

use crate::look::Rgb;
use crate::surface::text::{width, wrap};
use crate::surface::{colors, Area, FilesTo, Icon, Picture, Pointer, Shape, Weight, MAX_SHAPES, MAX_TEXT};

mod field;
pub mod theme;
pub(crate) mod window;

pub use field::{Field, MAX_FIELD};
pub use window::{leave, open, Glass, Pane, Window};

use theme::*;

/// A window is laid out no larger than this: what it says of its size is a stranger's word.
const LARGEST: u16 = 8000;

/// A place, reckoned without fear of its edges.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Box {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

pub const fn at(x: i32, y: i32, w: i32, h: i32) -> Box {
    Box { x, y, w, h }
}

impl Box {
    pub fn area(self) -> Area {
        let place = |v: i32| v.clamp(i16::MIN.into(), i16::MAX.into()) as i16;
        let length = |v: i32| v.clamp(0, u16::MAX.into()) as u16;
        Area { x: place(self.x), y: place(self.y), width: length(self.w), height: length(self.h) }
    }

    pub fn bottom(self) -> i32 {
        self.y + self.h
    }

    pub fn right(self) -> i32 {
        self.x + self.w
    }

    /// What of it lies in `other`.
    pub fn within(self, other: Box) -> Box {
        let (x, y) = (self.x.max(other.x), self.y.max(other.y));
        at(x, y, (self.right().min(other.right()) - x).max(0), (self.bottom().min(other.bottom()) - y).max(0))
    }

    pub fn is_empty(self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    pub fn grown(self, by: i32) -> Box {
        at(self.x - by, self.y - by, self.w + 2 * by, self.h + 2 * by)
    }

    fn holds(self, x: i16, y: i16) -> bool {
        self.area().holds(x, y)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Button,
    /// It takes what is typed.
    Field,
    /// All beside an open menu. No key goes there.
    Beside,
}

/// Something on a page that can be used.
#[derive(Clone, Debug)]
pub struct Spot<A> {
    /// What of it can be seen, and so clicked.
    pub seen: Box,
    /// All of it: on a page longer than the window, a key can go where nothing can be seen yet.
    pub whole: Box,
    pub act: A,
    pub kind: Kind,
    pub name: String,
    /// It moves with the page.
    pub scrolls: bool,
}

/// What a key or the mouse did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Did<A> {
    Nothing,
    /// Something is lit now that was not.
    Moved,
    Do(A),
}

/// The mouse and the keyboard, on the page as it was last laid out.
pub struct Hands<A> {
    spots: Vec<Spot<A>>,
    /// What Enter does in a field.
    enter: Option<A>,
    focus: Option<A>,
    /// A key moved it there, so it is marked.
    keyed: bool,
    over: Option<A>,
    down: Option<A>,
}

impl<A> Default for Hands<A> {
    fn default() -> Hands<A> {
        Hands { spots: Vec::new(), enter: None, focus: None, keyed: false, over: None, down: None }
    }
}

impl<A: Clone + PartialEq> Hands<A> {
    pub fn focus(&self) -> Option<&A> {
        self.focus.as_ref()
    }

    /// Whether what is typed goes into a field.
    pub fn in_field(&self) -> bool {
        self.focused().is_some_and(|spot| spot.kind == Kind::Field)
    }

    fn focused(&self) -> Option<&Spot<A>> {
        self.spots.iter().find(|spot| Some(&spot.act) == self.focus.as_ref())
    }

    /// Where a key just went, if it has to be scrolled to.
    pub fn to_see(&self) -> Option<Box> {
        self.focused().filter(|spot| spot.scrolls).map(|spot| spot.whole)
    }

    pub fn go_to(&mut self, act: Option<A>) {
        (self.focus, self.keyed) = (act, false);
    }

    /// Where the keyboard is, to come back to.
    pub fn place(&self) -> Option<(A, bool)> {
        self.focus.clone().map(|act| (act, self.keyed))
    }

    pub fn come_back(&mut self, place: Option<(A, bool)>) {
        if let Some((act, keyed)) = place {
            (self.focus, self.keyed) = (Some(act), keyed);
        }
    }

    /// Nothing can be used until the next page is laid out.
    pub fn forget(&mut self) {
        *self = Hands::default();
    }

    pub fn spots(&self) -> &[Spot<A>] {
        &self.spots
    }

    pub fn pointer(&mut self, what: Pointer, x: i16, y: i16) -> Did<A> {
        // The last one lies on top.
        let spot = self.spots.iter().rev().find(|spot| spot.seen.holds(x, y)).filter(|_| what != Pointer::Left);
        let over = spot.map(|spot| spot.act.clone());
        let kind = spot.map(|spot| spot.kind);
        let moved = if self.over == over { Did::Nothing } else { Did::Moved };
        self.over = over.clone();
        match what {
            Pointer::Pressed => {
                self.down = over.clone();
                if kind == Some(Kind::Field) {
                    self.go_to(over);
                }
                Did::Moved
            }
            Pointer::Released => match (self.down.take(), over, kind) {
                (Some(down), Some(over), Some(Kind::Button | Kind::Beside)) if down == over => Did::Do(over),
                _ => Did::Moved,
            },
            Pointer::Left => {
                self.down = None;
                moved
            }
            Pointer::Moved | Pointer::Wheel(_) => moved,
        }
    }

    /// A key that no field wanted.
    pub fn key(&mut self, key: &KeyEvent) -> Did<A> {
        if key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) {
            return Did::Nothing;
        }
        let field = self.in_field();
        match key.code {
            KeyCode::Tab if key.modifiers.contains(KeyModifiers::SHIFT) => self.step(-1),
            KeyCode::Tab => self.step(1),
            KeyCode::BackTab => self.step(-1),
            KeyCode::Up | KeyCode::Left if !field || key.code == KeyCode::Up => self.step(-1),
            KeyCode::Down | KeyCode::Right if !field || key.code == KeyCode::Down => self.step(1),
            KeyCode::Enter if field => self.enter.clone().map_or(Did::Nothing, Did::Do),
            KeyCode::Enter | KeyCode::Char(' ') if !field => self.focused().map_or(Did::Nothing, |spot| Did::Do(spot.act.clone())),
            _ => Did::Nothing,
        }
    }

    fn step(&mut self, by: isize) -> Did<A> {
        let there: Vec<&A> = self.spots.iter().filter(|spot| spot.kind != Kind::Beside).map(|spot| &spot.act).collect();
        if there.is_empty() {
            return Did::Nothing;
        }
        let count = there.len() as isize;
        let next = match there.iter().position(|act| Some(*act) == self.focus.as_ref()) {
            Some(now) => (now as isize + by).rem_euclid(count),
            None if by > 0 => 0,
            None => count - 1,
        };
        (self.focus, self.keyed) = (Some(there[next as usize].clone()), true);
        Did::Moved
    }
}

/// How a button looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Button {
    /// The next step. One on a page at most.
    Main,
    Soft,
    /// A plain blue word.
    Word,
    /// A plain word for what can't be undone.
    Danger,
}

/// A page being laid out.
pub struct Sheet<'a, A> {
    hands: &'a Hands<A>,
    /// The whole window.
    pub all: Box,
    /// Nothing outside can be used, and no text shows there.
    pub clip: Box,
    /// What is laid out now moves with the page.
    pub scrolls: bool,
    shapes: Vec<Shape>,
    spots: Vec<Spot<A>>,
    /// What Enter does in a field.
    pub enter: Option<A>,
    /// Where typing goes as the page comes.
    pub first: Option<A>,
    pub files: Option<FilesTo>,
    /// See [`Picture::alone`].
    pub alone: Option<u16>,
    /// What the icon under the mouse does, and where that is.
    tip: Option<(Box, String)>,
}

/// The largest size laid out for a window that says it has this one.
pub fn fair((w, h): (u16, u16)) -> (u16, u16) {
    (w.min(LARGEST), h.min(LARGEST))
}

/// `text` as far as it fits into `room`, with dots where it was cut.
pub fn fit(text: &str, size: u8, weight: Weight, room: i32) -> String {
    let wide = |text: &str| i32::from(width(text, size, weight));
    // No line of a window shows more than this, so no more is measured.
    let end = text.char_indices().nth(LARGEST.into()).map_or(text.len(), |(at, _)| at);
    let whole = &text[..end];
    if end == text.len() && whole.len() <= MAX_TEXT && wide(whole) <= room {
        return whole.to_owned();
    }
    let dots = wide("…");
    if dots > room {
        return String::new();
    }
    let ends: Vec<usize> = whole.char_indices().map(|(at, _)| at).filter(|at| *at + "…".len() <= MAX_TEXT).collect();
    let fits = ends.partition_point(|end| wide(&whole[..*end]) + dots <= room);
    let end = fits.checked_sub(1).map_or(0, |last| ends[last]);
    format!("{}…", whole[..end].trim_end())
}

impl<'a, A: Clone + PartialEq> Sheet<'a, A> {
    pub fn new((w, h): (u16, u16), hands: &'a Hands<A>) -> Sheet<'a, A> {
        let all = at(0, 0, w.into(), h.into());
        let mut sheet = Sheet {
            hands,
            all,
            clip: all,
            scrolls: false,
            shapes: vec![],
            spots: vec![],
            enter: None,
            first: None,
            files: None,
            alone: None,
            tip: None,
        };
        sheet.fill(all, [0; 4], colors::GROUND);
        sheet
    }

    /// Another one for the same window, to see on it how high something is.
    pub fn blank(&self) -> Sheet<'a, A> {
        Sheet::new((self.all.w as u16, self.all.h as u16), self.hands)
    }

    /// Done: the page for the window, and what can be used on it for the hands.
    pub fn done(mut self) -> (Picture, Laid<A>) {
        // (where the page has just come, nothing is lit yet)
        if let Some(spot) = self.hands.focus.as_ref().filter(|_| self.hands.keyed).and_then(|f| self.spots.iter().find(|s| s.act == *f)) {
            let around = spot.whole.grown(2);
            if spot.seen == spot.whole {
                self.outline(around, CORNER + 2, colors::YOU_WORD);
            }
        }
        self.show_tip();
        let (width, height) = (self.all.w as u16, self.all.h as u16);
        let picture = Picture { number: 0, width, height, shapes: self.shapes, files: self.files, alone: self.alone };
        (picture, Laid { spots: self.spots, enter: self.enter, first: self.first })
    }

    /// Over all else: under the icon, or over it at the end of the window.
    fn show_tip(&mut self) {
        let Some((icon, name)) = self.tip.take() else { return };
        self.clip = self.all;
        let room = (self.all.w - 2 * (LEAST + FIELD_PAD)).max(1);
        let wide = i32::from(width(&name, SMALL.size, Weight::Regular)).min(room) + 2 * FIELD_PAD;
        let high = SMALL.line + 2 * NEAR;
        let x = (icon.x + (icon.w - wide) / 2).min(self.all.right() - LEAST - wide).max(LEAST);
        let under = icon.bottom() + MENU_PAD;
        let y = if under + high <= self.all.bottom() { under } else { icon.y - MENU_PAD - high };
        self.fill(at(x, y, wide, high), [MENU_CORNER; 4], colors::TIP);
        self.text(at(x + FIELD_PAD, y, wide - 2 * FIELD_PAD, high), SMALL, Weight::Regular, colors::TEXT, &name);
    }

    /// Where keys go.
    pub fn focus(&self) -> Option<&A> {
        self.hands.focus()
    }

    /// Where something that was laid out can be used.
    pub fn place_of(&self, act: &A) -> Option<Box> {
        self.spots.iter().find(|spot| spot.act == *act).map(|spot| spot.seen)
    }

    fn add(&mut self, shape: Shape) {
        if self.shapes.len() < MAX_SHAPES {
            self.shapes.push(shape);
        }
    }

    pub fn fill(&mut self, place: Box, radius: [u8; 4], color: Rgb) {
        if !place.within(self.clip).is_empty() {
            self.add(Shape::Fill { area: place.area(), radius, color });
        }
    }

    /// Where the next shape goes, for [`Sheet::fill_under`].
    pub fn mark(&self) -> usize {
        self.shapes.len()
    }

    /// Behind all that was laid out since `mark`.
    pub fn fill_under(&mut self, mark: usize, place: Box, radius: u8, color: Rgb) {
        let before = self.shapes.len();
        self.fill(place, [radius; 4], color);
        if self.shapes.len() > before {
            self.shapes[mark..].rotate_right(1);
        }
    }

    pub fn outline(&mut self, place: Box, radius: u8, color: Rgb) {
        if !place.within(self.clip).is_empty() {
            self.add(Shape::Outline { area: place.area(), radius, color });
        }
    }

    /// One line of text in the middle of `place`'s height, cut where that ends. How wide it is.
    pub fn text(&mut self, place: Box, kind: Type, weight: Weight, color: Rgb, text: &str) -> i32 {
        let text = fit(text, kind.size, weight, place.w);
        let wide = i32::from(width(&text, kind.size, weight));
        self.raw_text(place, kind, weight, color, text);
        wide
    }

    fn raw_text(&mut self, place: Box, kind: Type, weight: Weight, color: Rgb, text: String) {
        let within = at(place.x, place.y, self.all.right() - place.x, place.h).within(self.clip);
        if text.is_empty() || within.is_empty() {
            return;
        }
        // Capitals are two thirds as high as the size, and stand in the middle.
        let base = place.y + place.h / 2 + i32::from(kind.size) / 3;
        let Area { x, y, .. } = at(place.x, base, 0, 0).area();
        self.add(Shape::Text { x, y, size: kind.size, weight, color, within: within.area(), text: text.into() });
    }

    /// As many lines as it takes, from `y` on. How high they are.
    pub fn paragraph(&mut self, x: i32, y: i32, w: i32, kind: Type, color: Rgb, text: &str) -> i32 {
        let lines = wrap(text, kind.size, Weight::Regular, w.clamp(1, u16::MAX.into()) as u16);
        for (n, line) in lines.iter().enumerate() {
            self.raw_text(at(x, y + n as i32 * kind.line, w, kind.line), kind, Weight::Regular, color, text[line.clone()].to_owned());
        }
        lines.len() as i32 * kind.line
    }

    /// Something that can be used, without a look of its own. Whether the mouse is on it.
    pub fn spot(&mut self, whole: Box, name: &str, act: A, kind: Kind) -> bool {
        let over = self.hands.over.as_ref() == Some(&act);
        self.spots.push(Spot { seen: whole.within(self.clip), whole, act, kind, name: name.to_owned(), scrolls: self.scrolls });
        over
    }

    /// A menu lies over all that is there: only what comes now can be used, and a click beside it does `close`.
    pub fn over_all(&mut self, close: A) {
        self.spots.clear();
        (self.enter, self.first, self.clip, self.scrolls, self.tip) = (None, None, self.all, false, None);
        self.spot(self.all, "", close, Kind::Beside);
    }

    pub fn button_width(name: &str, look: Button) -> i32 {
        let (weight, pad) = match look {
            Button::Main => (Weight::Bold, BUTTON_PAD),
            Button::Soft => (Weight::Regular, BUTTON_PAD),
            Button::Word | Button::Danger => (Weight::Regular, 0),
        };
        i32::from(width(name, BODY.size, weight)) + 2 * pad
    }

    /// Its width. A plain word stands where `x` says; the place to click is a little wider.
    pub fn button(&mut self, x: i32, y: i32, name: &str, look: Button, act: A) -> i32 {
        let w = Self::button_width(name, look);
        let place = at(x, y, w, BUTTON);
        let plain = matches!(look, Button::Word | Button::Danger);
        let whole = if plain { at(x - WORD_PAD, y, w + 2 * WORD_PAD, BUTTON) } else { place };
        let over = self.spot(whole, name, act, Kind::Button);
        let (weight, behind, color) = match look {
            Button::Main => (Weight::Bold, Some(if over { colors::YOU_OVER } else { colors::YOU }), colors::TEXT),
            Button::Soft => (Weight::Regular, Some(if over { colors::LINE } else { colors::RAISED }), colors::TEXT),
            Button::Word => (Weight::Regular, over.then_some(colors::RAISED), colors::YOU_WORD),
            Button::Danger => (Weight::Regular, over.then_some(colors::DANGER), colors::DANGER_WORD),
        };
        if let Some(behind) = behind {
            self.fill(whole, [CORNER; 4], behind);
        }
        let pad = if plain { 0 } else { BUTTON_PAD };
        self.text(at(x + pad, y, w - 2 * pad, BUTTON), BODY, weight, color, name);
        w
    }

    pub fn choice_width(name: &str) -> i32 {
        Self::button_width(name, Button::Word) + ARROW
    }

    /// A plain word that opens a menu, with a small arrow after it.
    pub fn choice(&mut self, x: i32, y: i32, name: &str, act: A) {
        let w = Self::choice_width(name);
        let whole = at(x - WORD_PAD, y, w + 2 * WORD_PAD, BUTTON);
        if self.spot(whole, name, act, Kind::Button) {
            self.fill(whole, [CORNER; 4], colors::RAISED);
        }
        let wide = self.text(at(x, y, w - ARROW, BUTTON), BODY, Weight::Regular, colors::YOU_WORD, name);
        // (the arrow is small in the middle of its icon, so that reaches over the word)
        self.sign(at(x + wide - (ICON - ARROW) / 2, y, ICON, BUTTON), Icon::Down, colors::YOU_WORD);
    }

    /// Buttons beside each other, or under each other where there is no room. How high they are.
    pub fn buttons(&mut self, x: i32, y: i32, w: i32, all: Vec<(&str, Button, A)>) -> i32 {
        let gap = |look| if matches!(look, Button::Word | Button::Danger) { BUTTON_PAD + GAP } else { GAP };
        let (mut left, mut top) = (x, y);
        for (name, look, act) in all {
            let wide = Self::button_width(name, look);
            if left > x {
                left += gap(look);
                if left + wide > x + w {
                    (left, top) = (x, top + BUTTON + GAP);
                }
            }
            left += self.button(left, top, name, look, act);
        }
        top + BUTTON - y
    }

    #[allow(clippy::too_many_arguments)]
    pub fn icon(&mut self, x: i32, y: i32, icon: Icon, name: &str, color: Rgb, lit: bool, act: A) {
        let place = at(x, y, BUTTON, BUTTON);
        let over = self.spot(place, name, act, Kind::Button);
        if over {
            self.tip = Some((place, name.to_owned()));
        }
        if over || lit {
            self.fill(place, [CORNER; 4], colors::RAISED);
        }
        self.sign(place, icon, if over || lit { colors::TEXT } else { color });
    }

    /// A round one, for what is done again and again. `ready`: there is something to do it with.
    pub fn round_icon(&mut self, x: i32, y: i32, icon: Icon, name: &str, ready: bool, act: A) {
        let place = at(x, y, BUTTON, BUTTON);
        let over = self.spot(place, name, act, Kind::Button);
        if over {
            self.tip = Some((place, name.to_owned()));
        }
        let behind = match (ready, over) {
            (true, true) => colors::YOU_OVER,
            (true, false) => colors::YOU,
            _ => colors::RAISED,
        };
        self.fill(place, [(BUTTON / 2) as u8; 4], behind);
        self.sign(place, icon, if ready { colors::TEXT } else { colors::QUIET });
    }

    /// The same with its name beside it, as wide as `place`.
    pub fn icon_row(&mut self, place: Box, icon: Icon, name: &str, color: Rgb, lit: bool, act: A) {
        if self.spot(place, name, act, Kind::Button) || lit {
            self.fill(place, [CORNER; 4], colors::RAISED);
        }
        self.sign(at(place.x, place.y, BUTTON, place.h), icon, color);
        self.text(at(place.x + BUTTON, place.y, place.w - BUTTON - GAP, place.h), BODY, Weight::Regular, color, name);
    }

    fn sign(&mut self, place: Box, icon: Icon, color: Rgb) {
        let area = at(place.x + (place.w - ICON) / 2, place.y + (place.h - ICON) / 2, ICON, ICON);
        if !area.within(self.clip).is_empty() {
            self.add(Shape::Icon { area: area.area(), icon, color });
        }
    }

    /// A line with a name over it, to type in. How high both are.
    pub fn field(&mut self, x: i32, y: i32, w: i32, name: &str, field: &Field, act: A) -> i32 {
        self.field_like(x, y, w, (name, ""), field, act)
    }

    /// The same, with an example of what belongs there, as long as nothing is typed.
    pub fn field_like(&mut self, x: i32, y: i32, w: i32, (name, example): (&str, &str), field: &Field, act: A) -> i32 {
        let named = if name.is_empty() { 0 } else { BODY.line + NEAR };
        if named > 0 {
            self.text(at(x, y, w, BODY.line), BODY, Weight::Regular, colors::TEXT, name);
        }
        let place = at(x, y + named, w, BUTTON);
        self.spot(place, name, act.clone(), Kind::Field);
        let here = self.hands.focus.as_ref() == Some(&act);
        self.fill(place, [CORNER; 4], colors::GROUND);
        self.outline(place, CORNER, if here { colors::YOU_WORD } else { colors::EDGE });
        let inside = at(x + FIELD_PAD, place.y, w - 2 * FIELD_PAD, BUTTON);
        if field.is_empty() {
            // (a little further on, clear of the cursor)
            self.text(at(inside.x + 2, inside.y, inside.w - 2, inside.h), BODY, Weight::Regular, colors::QUIET, example);
        }
        self.typed(inside, field, here);
        named + BUTTON
    }

    /// A passphrase that is typed elsewhere: only how long it is.
    pub fn dots(&mut self, x: i32, y: i32, w: i32, name: &str, long: usize, act: A) -> i32 {
        let mut field = Field::plain();
        field.set(&"•".repeat(long.min(MAX_FIELD / "•".len())));
        self.field(x, y, w, name, &field, act)
    }

    /// What is in a field: the part of it around the cursor that fits.
    fn typed(&mut self, place: Box, field: &Field, here: bool) {
        let dots;
        let (text, cursor) = if field.secret {
            // (what is typed is nowhere in it, only how long it is, and that no longer than fits)
            let one = i32::from(width("•", BODY.size, Weight::Regular)).max(1);
            let most = (place.w / one).max(1) as usize;
            let before = field.text()[..field.cursor()].chars().count();
            let after = field.text().chars().count() - before;
            let (before, after) = (before.min(most - 1), after.min(most - 1 - before.min(most - 1)));
            dots = "•".repeat(before + after);
            (dots.as_str(), before * "•".len())
        } else {
            (field.text(), field.cursor())
        };
        let (from, to) = around(text, cursor, place.w - 1);
        self.raw_text(place, BODY, Weight::Regular, colors::TEXT, text[from..to].to_owned());
        if here {
            let before = i32::from(width(&text[from..cursor], BODY.size, Weight::Regular));
            self.cursor(place.x + before, place.y + (place.h - BODY.line) / 2);
        }
    }

    pub fn cursor(&mut self, x: i32, y: i32) {
        let place = at(x, y, 1, BODY.line);
        if !place.within(self.clip).is_empty() {
            let Area { x, y, .. } = place.area();
            self.add(Shape::Cursor { x, y, height: BODY.line as u8 });
        }
    }

    /// Its width is [`SWITCH`]'s, its height a button's.
    pub fn switch(&mut self, x: i32, y: i32, on: bool, name: &str, act: A) {
        let (w, h) = SWITCH;
        self.spot(at(x, y, w, BUTTON), name, act, Kind::Button);
        let bar = at(x, y + (BUTTON - h) / 2, w, h);
        self.fill(bar, [(h / 2) as u8; 4], if on { colors::YOU } else { OFF });
        let knob = h - 2 * SWITCH_PAD;
        let left = if on { bar.right() - SWITCH_PAD - knob } else { bar.x + SWITCH_PAD };
        let color = colors::TEXT;
        self.fill(at(left, bar.y + SWITCH_PAD, knob, knob), [(knob / 2) as u8; 4], color);
    }

    /// A box that is chosen or not. What can be clicked is the line it is on.
    pub fn check(&mut self, x: i32, y: i32, on: bool) {
        let place = at(x, y, CHECK, CHECK);
        if on {
            self.fill(place, [4; 4], colors::YOU);
            self.sign(place, Icon::Tick, colors::TEXT);
        } else {
            self.outline(place, 4, colors::EDGE);
        }
    }

    /// Someone in a list: a round picture with the first letter of the name.
    pub fn face(&mut self, x: i32, y: i32, size: i32, color: Rgb, letter: &str) {
        self.fill(at(x, y, size, size), [(size / 2) as u8; 4], color);
        let kind = Type { size: (size * RING_LETTER / 100).clamp(1, 255) as u8, line: size };
        let wide = i32::from(width(letter, kind.size, Weight::Bold));
        self.raw_text(at(x + (size - wide) / 2, y, wide, size), kind, Weight::Bold, colors::ON_FACE, letter.to_owned());
    }

    /// The ring of a key: with a letter on it, or, large, with the lines cut in.
    pub fn ring(&mut self, x: i32, y: i32, size: i32, seed: [u8; 8], color: Rgb, letter: Option<&str>) {
        let place = at(x, y, size, size);
        if place.within(self.clip).is_empty() {
            return;
        }
        let lines = letter.is_none().then_some(colors::INK);
        self.add(Shape::Ring { area: place.area(), seed, color, lines });
        if let Some(letter) = letter {
            let kind = Type { size: (size * RING_LETTER / 100).clamp(1, 255) as u8, line: size };
            let wide = i32::from(width(letter, kind.size, Weight::Bold));
            self.raw_text(at(x + (size - wide) / 2, y, wide, size), kind, Weight::Bold, colors::INK, letter.to_owned());
        }
    }
}

/// The part of `text` around the cursor that fits into `room`: from where, and to where.
fn around(text: &str, cursor: usize, room: i32) -> (usize, usize) {
    let wide = |text: &str| i32::from(width(text, BODY.size, Weight::Regular));
    let mut from = 0;
    if wide(&text[..cursor]) > room {
        let starts: Vec<usize> = text[..cursor].char_indices().map(|(at, _)| at).collect();
        let gone = starts.partition_point(|start| wide(&text[*start..cursor]) > room);
        from = starts.get(gone).copied().unwrap_or(cursor);
    }
    let ends: Vec<usize> = text[cursor..].char_indices().map(|(at, c)| cursor + at + c.len_utf8()).collect();
    let fits = ends.partition_point(|end| wide(&text[from..*end]) <= room);
    (from, fits.checked_sub(1).map_or(cursor, |last| ends[last]))
}

/// What can be used on a page that was laid out.
pub struct Laid<A> {
    spots: Vec<Spot<A>>,
    enter: Option<A>,
    first: Option<A>,
}

impl<A: Clone + PartialEq> Hands<A> {
    /// The page that is there now. True if something else is lit now than it was laid out with: lay it out again.
    pub fn take(&mut self, laid: Laid<A>) -> bool {
        (self.spots, self.enter) = (laid.spots, laid.enter);
        let there = |act: &Option<A>| act.as_ref().is_some_and(|act| self.spots.iter().any(|spot| spot.act == *act));
        if !there(&self.down) {
            self.down = None;
        }
        if there(&self.focus) || (self.focus.is_none() && laid.first.is_none()) {
            return false;
        }
        (self.focus, self.keyed) = (laid.first, false);
        true
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// All text of a picture, top to bottom as it was laid out.
    pub(crate) fn words(picture: &Picture) -> String {
        let text = |shape: &Shape| if let Shape::Text { text, .. } = shape { Some(text.to_string()) } else { None };
        picture.shapes.iter().filter_map(text).collect::<Vec<_>>().join("\n")
    }

    #[derive(Clone, Debug, PartialEq)]
    enum Tap {
        Field,
        No,
        Yes,
        Close,
    }

    fn page(hands: &mut Hands<Tap>, field: &Field) -> Picture {
        loop {
            let mut sheet = Sheet::new((300, 200), hands);
            sheet.field(10, 10, 100, "Name", field, Tap::Field);
            sheet.buttons(10, 100, 280, vec![("No", Button::Soft, Tap::No), ("Yes", Button::Main, Tap::Yes)]);
            (sheet.enter, sheet.first) = (Some(Tap::No), Some(Tap::Field));
            let (picture, laid) = sheet.done();
            if !hands.take(laid) {
                return picture;
            }
        }
    }

    fn press(hands: &mut Hands<Tap>, code: KeyCode) -> Did<Tap> {
        hands.key(&KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn a_key_goes_everywhere_the_mouse_does() {
        let (mut hands, field) = (Hands::default(), Field::plain());
        page(&mut hands, &field);
        assert!(hands.focus() == Some(&Tap::Field) && hands.in_field());
        assert_eq!(press(&mut hands, KeyCode::Char(' ')), Did::Nothing, "a space is text there");
        assert_eq!(press(&mut hands, KeyCode::Enter), Did::Do(Tap::No));
        for (code, now) in [
            (KeyCode::Tab, Tap::No),
            (KeyCode::Right, Tap::Yes),
            (KeyCode::Tab, Tap::Field),
            (KeyCode::BackTab, Tap::Yes),
            (KeyCode::Up, Tap::No),
        ] {
            assert_eq!(press(&mut hands, code), Did::Moved);
            assert_eq!(hands.focus(), Some(&now));
        }
        assert_eq!(press(&mut hands, KeyCode::Enter), Did::Do(Tap::No));
        // A click counts where it went down and up, and only there.
        let (no, yes) = (hands.spots()[1].seen, hands.spots()[2].seen);
        let point = |place: Box| ((place.x + 1) as i16, (place.y + 1) as i16);
        let mut click = |down: Box, up: Box| {
            hands.pointer(Pointer::Pressed, point(down).0, point(down).1);
            hands.pointer(Pointer::Released, point(up).0, point(up).1)
        };
        assert_eq!(click(yes, yes), Did::Do(Tap::Yes));
        assert_eq!(click(no, yes), Did::Moved);
    }

    #[test]
    fn under_an_open_menu_nothing_can_be_used() {
        let hands: Hands<Tap> = Hands::default();
        let mut sheet = Sheet::new((300, 200), &hands);
        sheet.button(10, 10, "Yes", Button::Main, Tap::Yes);
        sheet.over_all(Tap::Close);
        sheet.button(100, 100, "No", Button::Soft, Tap::No);
        let (_, laid) = sheet.done();
        let mut hands = Hands::default();
        hands.take(laid);
        hands.pointer(Pointer::Pressed, 12, 12);
        assert_eq!(hands.pointer(Pointer::Released, 12, 12), Did::Do(Tap::Close));
        press(&mut hands, KeyCode::Tab);
        press(&mut hands, KeyCode::Tab);
        assert_eq!(hands.focus(), Some(&Tap::No));
    }

    #[test]
    fn a_secret_is_never_in_the_picture_and_the_cursor_always_is() {
        let (mut hands, mut field) = (Hands::default(), Field::secret(1000));
        field.insert(&"hunter2 ".repeat(40));
        let picture = page(&mut hands, &field);
        assert!(!words(&picture).contains("hunter"));
        let mut plain = Field::plain();
        plain.insert(&"a longer text than fits ".repeat(9));
        for field in [&mut field, &mut plain] {
            for code in [KeyCode::End, KeyCode::Home] {
                field.key(&KeyEvent::new(code, KeyModifiers::NONE));
                let picture = page(&mut hands, field);
                let cursor = picture.shapes.iter().find_map(|s| if let Shape::Cursor { x, .. } = s { Some(*x) } else { None });
                assert!((22..110 - 11).contains(&cursor.unwrap()), "{cursor:?}");
            }
        }
    }

    #[test]
    fn what_does_not_fit_is_cut_with_dots() {
        assert_eq!(fit("short", 15, Weight::Regular, 200), "short");
        let cut = fit("a much longer line of text", 15, Weight::Regular, 60);
        assert!(cut.ends_with('…') && cut.len() < 20 && width(&cut, 15, Weight::Regular) <= 60, "{cut}");
        assert_eq!(fit("anything", 15, Weight::Regular, 0), "");
        assert!(fit(&"ž".repeat(100_000), 15, Weight::Regular, i32::MAX).len() <= MAX_TEXT);
    }
}
