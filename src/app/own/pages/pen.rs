// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! How a page is laid out: from the top down, each thing under the one before.

use super::*;
use crate::look::Rgb;
use crate::ui::{at, Box, Kind};

/// What a text is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Quiet,
    /// What went wrong.
    Wrong,
}

impl Tone {
    fn color(self) -> Rgb {
        match self {
            Tone::Plain => colors::TEXT,
            Tone::Quiet => colors::QUIET,
            Tone::Wrong => colors::DANGER_WORD,
        }
    }
}

/// What stands at the end of a line of the settings.
pub enum End<'t> {
    Switch(bool, Tap),
    Word(&'t str, Tap),
    /// A word that opens a menu.
    Choice(&'t str, Tap),
    Quiet(&'t str),
}

/// Lays a page out, line by line.
pub struct Pen<'s, 'h> {
    pub state: &'s State,
    pub sheet: &'s mut Sheet<'h, Tap>,
    pub x: i32,
    pub w: i32,
    pub y: i32,
}

/// The lines of a box for several.
const BOX: i32 = 6;
/// Less room than this for a name, and what is at the end of its line goes under it.
const NAME: i32 = 110;

impl Pen<'_, '_> {
    pub fn gap(&mut self, by: i32) {
        self.y += by;
    }

    pub fn text(&mut self, tone: Tone, text: &str) {
        self.y += self.sheet.paragraph(self.x, self.y, self.w, BODY, tone.color(), text);
    }

    pub fn small(&mut self, text: &str) {
        self.y += self.sheet.paragraph(self.x, self.y, self.w, SMALL, colors::QUIET, text);
    }

    /// Over a step or a part of the page.
    pub fn title(&mut self, text: &str) {
        self.y += bold(self.sheet, at(self.x, self.y, self.w, 0), BODY, text);
    }

    pub fn buttons(&mut self, all: Vec<(&str, Button, Tap)>) {
        self.y += self.sheet.buttons(self.x, self.y, self.w, all);
    }

    pub fn field(&mut self, name: &str, field: &Field, slot: Slot) {
        self.field_like(name, "", field, slot);
    }

    /// With an example of what belongs there.
    pub fn field_like(&mut self, name: &str, example: &str, field: &Field, slot: Slot) {
        self.y += self.sheet.field_like(self.x, self.y, self.w, (name, example), field, Tap::Slot(slot));
    }

    /// A line to type in, or (None) one to read, and a button beside it or under it. The name is not shown: the title over it says it.
    pub fn line(&mut self, what: Result<(&Field, Slot, &str), &str>, (button, look, tap): (&str, Button, Tap)) {
        let wide = Sheet::<Tap>::button_width(button, look);
        let beside = self.w - wide - GAP >= 2 * NAME;
        let w = if beside { self.w - wide - GAP } else { self.w };
        match what {
            Ok((field, slot, example)) => {
                self.sheet.field_like(self.x, self.y, w, ("", example), field, Tap::Slot(slot));
            }
            Err(text) => {
                let place = at(self.x, self.y, w, BUTTON);
                self.sheet.fill(place, [CORNER; 4], colors::GROUND);
                self.sheet.outline(place, CORNER, colors::EDGE);
                self.sheet.text(at(place.x + FIELD_PAD, place.y, w - 2 * FIELD_PAD, BUTTON), BODY, Weight::Regular, colors::TEXT, text);
            }
        }
        let x = if beside {
            self.x + w + GAP
        } else {
            self.y += BUTTON + GAP;
            self.x
        };
        self.sheet.button(x, self.y, button, look, tap);
        self.y += BUTTON;
    }

    /// A box of several lines to type in, with its name over it: the lines around the cursor that fit.
    pub fn lines(&mut self, name: &str, field: &Field, slot: Slot) {
        self.text(Tone::Plain, name);
        self.gap(NEAR);
        let place = at(self.x, self.y, self.w, BOX * BODY.line + 2 * BUBBLE_Y);
        self.sheet.spot(place, name, Tap::Slot(slot), Kind::Field);
        let here = self.sheet.focus() == Some(&Tap::Slot(slot));
        self.sheet.fill(place, [CORNER; 4], colors::GROUND);
        self.sheet.outline(place, CORNER, if here { colors::YOU_WORD } else { colors::EDGE });
        let inside = at(place.x + FIELD_PAD, place.y + BUBBLE_Y, (place.w - 2 * FIELD_PAD).max(1), BOX * BODY.line);
        let (text, cursor) = (field.text(), field.cursor());
        let lines = wrap(text, BODY.size, Weight::Regular, inside.w as u16);
        let row = lines.iter().rposition(|line| line.start <= cursor).unwrap_or(0);
        let first = (row + 1).saturating_sub(BOX as usize);
        let line_at = |n: usize| at(inside.x, inside.y + (n - first) as i32 * BODY.line, inside.w, BODY.line);
        for (n, line) in lines.iter().enumerate().skip(first).take(BOX as usize) {
            self.sheet.text(line_at(n), BODY, Weight::Regular, colors::TEXT, &text[line.clone()]);
        }
        if here {
            let before = i32::from(width(&text[lines[row].start..cursor], BODY.size, Weight::Regular)).min(inside.w);
            self.sheet.cursor(inside.x + before, line_at(row).y);
        }
        self.y = place.bottom();
    }

    /// A line of the settings: what it is, and what can be done about it.
    pub fn row(&mut self, name: &str, end: End<'_>) {
        let wide = match &end {
            End::Switch(..) => SWITCH.0,
            End::Word(word, _) => Sheet::<Tap>::button_width(word, Button::Word),
            End::Choice(word, _) => Sheet::<Tap>::choice_width(word),
            End::Quiet(word) => i32::from(width(word, BODY.size, Weight::Regular)),
        };
        let beside = self.w - wide - APART >= NAME;
        let room = if beside { self.w - wide - APART } else { self.w };
        let lines = wrap(name, BODY.size, Weight::Regular, room.max(1) as u16).len() as i32;
        let high = lines * BODY.line + SETTING - BODY.line;
        self.sheet.paragraph(self.x, self.y + (SETTING - BODY.line + 1) / 2, room, BODY, colors::TEXT, name);
        let (x, y) = if beside { (self.x + self.w - wide, self.y + (high - BUTTON) / 2) } else { (self.x, self.y + high - NEAR) };
        self.y = if beside { self.y + high } else { y + BUTTON + NEAR };
        self.end(x, y, name, end);
    }

    fn end(&mut self, x: i32, y: i32, name: &str, end: End<'_>) {
        match end {
            End::Switch(on, tap) => self.sheet.switch(x, y, on, name, tap),
            End::Word(word, tap) => {
                self.sheet.button(x, y, word, Button::Word, tap);
            }
            End::Choice(word, tap) => self.sheet.choice(x, y, word, tap),
            End::Quiet(word) => {
                self.sheet.text(at(x, y, self.x + self.w - x, BUTTON), BODY, Weight::Regular, colors::QUIET, word);
            }
        }
    }

    /// What `lay` lays out, on a card: things that belong together.
    pub fn card(&mut self, lay: impl FnOnce(&mut Self)) {
        let (x, w, y, under) = (self.x, self.w, self.y, self.sheet.mark());
        (self.x, self.w, self.y) = (x + CARD_PAD, (w - 2 * CARD_PAD).max(1), y + NEAR);
        lay(self);
        (self.x, self.w, self.y) = (x, w, self.y + NEAR);
        self.sheet.fill_under(under, at(x, y, w, self.y - y), CARD, colors::CARD);
    }

    /// Something with a title, a few words about it, and a button at its side.
    pub fn block(&mut self, title: &str, about: &str, button: Option<(&str, Button, Tap)>) {
        let wide = button.as_ref().map_or(0, |(name, look, _)| Sheet::<Tap>::button_width(name, *look));
        let beside = self.w - wide - EDGE >= NAME;
        let room = if beside { self.w - wide - EDGE } else { self.w };
        let from = self.y;
        self.y += bold(self.sheet, at(self.x, self.y, room, 0), BODY, title);
        self.y += self.sheet.paragraph(self.x, self.y, room, BODY, colors::QUIET, about);
        let Some((button, look, tap)) = button else { return };
        if beside {
            self.sheet.button(self.x + self.w - wide, from + ((self.y - from - BUTTON) / 2).max(0), button, look, tap);
            self.y = self.y.max(from + BUTTON);
        } else {
            self.y += GAP;
            self.sheet.button(self.x, self.y, button, look, tap);
            self.y += BUTTON;
        }
    }

    /// Someone, on a line that is chosen or not.
    pub fn choose(&mut self, who: &Conversation, chosen: bool) {
        let place = at(self.x, self.y, self.w, PERSON);
        let name = if chosen { format!("{}, chosen", who.name()) } else { who.name().to_owned() };
        self.sheet.spot(place, &name, Tap::Person(who.name().to_owned()), Kind::Button);
        self.person(who, CHECK);
        self.sheet.check(self.x + self.w - CHECK, self.y + (PERSON - CHECK) / 2, chosen);
        self.y += PERSON;
    }

    /// Someone, with a word at the end of the line.
    pub fn pick(&mut self, who: &Conversation, word: &str, tap: Tap) {
        let wide = Sheet::<Tap>::button_width(word, Button::Word);
        self.person(who, wide);
        self.sheet.button(self.x + self.w - wide, self.y + (PERSON - BUTTON) / 2, word, Button::Word, tap);
        self.y += PERSON;
    }

    fn person(&mut self, who: &Conversation, end: i32) {
        view::small_ring(self.state, self.sheet, self.x, self.y + (PERSON - RING_ROW) / 2, RING_ROW, Some(who));
        let left = RING_ROW + LEAST;
        let place = at(self.x + left, self.y, self.w - left - end - GAP, PERSON);
        self.sheet.text(place, BODY, Weight::Regular, colors::TEXT, who.name());
    }

    /// Groups to read aloud or write down: four beside each other, each at a place of its own, as not all digits are equally wide.
    pub fn numbers(&mut self, text: &str) {
        let groups: Vec<&str> = text.split_whitespace().collect();
        let widest = groups.iter().map(|group| i32::from(width(group, NUMBERS.size, Weight::Regular))).max().unwrap_or(0);
        let mut across = ACROSS;
        while across > 1 && self.w / (across as i32) < widest + LEAST {
            across /= 2;
        }
        let step = (self.w / across as i32).min(COLUMN);
        for row in groups.chunks(across) {
            for (n, group) in row.iter().enumerate() {
                // (its own width, whatever room there is: half a number must not look like a whole one)
                let place = at(self.x + n as i32 * step, self.y, widest + 1, NUMBERS.line);
                self.sheet.text(place, NUMBERS, Weight::Regular, colors::TEXT, group);
            }
            self.y += NUMBERS.line + LEAST;
        }
        self.y -= if groups.is_empty() { 0 } else { LEAST };
    }
}

/// The groups of a number beside each other, and how far they are apart.
const ACROSS: usize = 4;
const COLUMN: i32 = 96;

/// Bold lines from `place` down. How high they are.
pub fn bold(sheet: &mut Sheet<'_, Tap>, place: Box, kind: Type, text: &str) -> i32 {
    let lines = wrap(text, kind.size, Weight::Bold, place.w.clamp(1, u16::MAX.into()) as u16);
    for (n, line) in lines.iter().enumerate() {
        // (wrapped to that width already, so nothing is cut here)
        let place = at(place.x, place.y + n as i32 * kind.line, place.w.max(1) + 1, kind.line);
        sheet.text(place, kind, Weight::Bold, colors::TEXT, text[line.clone()].trim_end());
    }
    lines.len() as i32 * kind.line
}
