// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! How Chatty's windows move: values that glide to where they should be, and
//! pages that melt into the next one.
//!
//! Everything goes by the clock, never by the number of frames, so it takes as
//! long on a slow terminal as on a fast one. Nothing waits for it either: what
//! you press counts at once, and the picture follows. `CHATTY_STILL=1` turns
//! all of it off.

use std::time::Duration;

use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::Rect;
use ratatui::style::Color;

use crate::look::{color, mix, Rgb};

/// The time between two frames while something moves.
pub const FRAME: Duration = Duration::from_millis(16);

/// Told not to move.
pub fn still() -> bool {
    std::env::var_os("CHATTY_STILL").is_some_and(|v| !v.is_empty())
}

/// How fast a [`Glide`] goes: about 4.7 divided by this is how many seconds it takes.
pub const QUICK: f32 = 26.0;
pub const EASY: f32 = 8.0;

/// A value on its way to a goal: it starts and stops softly, never overshoots,
/// and can be sent elsewhere halfway without a jolt.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Glide {
    pub at: f32,
    pub goal: f32,
    speed: f32,
    pace: f32,
}

impl Glide {
    pub fn new(at: f32, pace: f32) -> Glide {
        Glide { at, goal: at, speed: 0.0, pace }
    }

    pub fn from_to(at: f32, goal: f32, pace: f32) -> Glide {
        Glide { goal, ..Glide::new(at, pace) }
    }

    pub fn rest(&mut self) {
        (self.at, self.speed) = (self.goal, 0.0);
    }

    pub fn moving(&self) -> bool {
        self.at != self.goal
    }

    /// Go on for `dt` seconds; whether it is still moving.
    pub fn step(&mut self, dt: f32) -> bool {
        if !self.moving() {
            return false;
        }
        // A spring that is damped just enough, solved exactly: any `dt` is safe.
        let gap = self.at - self.goal;
        let push = self.speed + self.pace * gap;
        let fade = (-self.pace * dt).exp();
        self.at = self.goal + (gap + push * dt) * fade;
        self.speed = (self.speed - self.pace * push * dt) * fade;
        if (self.at - self.goal).abs() < 0.004 && self.speed.abs() < 0.05 {
            self.rest();
        }
        self.moving()
    }
}

/// What a part of the window showed, melting into what it shows now, from the top down.
pub struct Melt {
    before: Buffer,
    area: Rect,
    age: f32,
    /// Seconds for one row, and by how much each row starts after the one above.
    each: f32,
    later: f32,
}

impl Melt {
    /// From what `before` has in `area`. A `page` flows down row by row; anything else changes as one.
    pub fn new(before: &Buffer, area: Rect, page: bool) -> Melt {
        let (each, later) = if page { (0.17, 0.0045) } else { (0.11, 0.0) };
        Melt { before: before.clone(), area: area.intersection(before.area), age: 0.0, each, later }
    }

    /// Go on for `dt` seconds; whether it goes on after that.
    pub fn step(&mut self, dt: f32) -> bool {
        self.age += dt;
        self.age < self.each + self.later * f32::from(self.area.height)
    }

    /// Lay what is left of it over `buf`, where the new picture is.
    pub fn lay(&self, buf: &mut Buffer) {
        if buf.area != self.before.area {
            return; // the window was resized
        }
        for y in self.area.top()..self.area.bottom() {
            let t = ((self.age - self.later * f32::from(y - self.area.top())) / self.each).clamp(0.0, 1.0);
            if t >= 1.0 {
                continue;
            }
            for x in self.area.left()..self.area.right() {
                let (old, new) = (&self.before[(x, y)], &mut buf[(x, y)]);
                if old != new {
                    *new = between(old, new, t);
                }
            }
        }
    }
}

fn rgb(c: Color) -> Option<Rgb> {
    match c {
        Color::Rgb(r, g, b) => Some((r, g, b)),
        _ => None,
    }
}

/// `a` in the colour `t` of the way to `b`.
fn blend(a: Color, b: Color, t: f32) -> Color {
    match (rgb(a), rgb(b)) {
        (Some(a), Some(b)) => color(mix(a, b, t)),
        _ if t < 0.5 => a,
        _ => b,
    }
}

/// The cell `t` (0 to 1) of the way from `old` to `new`: letters sink into the
/// background and the new ones rise out of it, pixels change colour.
fn between(old: &Cell, new: &Cell, t: f32) -> Cell {
    const PIXELS: &str = "▀";
    // An empty cell is two pixels of its background.
    let pixels = |cell: &Cell| match cell.symbol() {
        PIXELS => Some((cell.fg, cell.bg)),
        " " => Some((cell.bg, cell.bg)),
        _ => None,
    };
    if let (Some(a), Some(b)) = (pixels(old), pixels(new)) {
        let mut cell = new.clone();
        cell.set_symbol(PIXELS);
        (cell.fg, cell.bg) = (blend(a.0, b.0, t), blend(a.1, b.1, t));
        return cell;
    }
    let ground = blend(old.bg, new.bg, t);
    let mut cell = if t < 0.5 { old.clone() } else { new.clone() };
    cell.fg = if old.symbol() == new.symbol() {
        blend(old.fg, new.fg, t)
    } else if t < 0.5 {
        blend(old.fg, ground, t * 2.0)
    } else {
        blend(ground, new.fg, t * 2.0 - 1.0)
    };
    cell.bg = ground;
    cell
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::look::{ink, Canvas, BONE, INK, LIME};

    #[test]
    fn a_glide_arrives_softly_whatever_the_frames() {
        let run = |dt: f32| {
            let mut glide = Glide::new(0.0, QUICK);
            glide.goal = 10.0;
            let (mut time, mut last, mut fastest) = (0.0, 0.0, 0.0f32);
            while glide.step(dt) {
                time += dt;
                assert!(glide.at >= last && glide.at <= 10.0, "no jolt back, and never past the goal: {}", glide.at);
                fastest = fastest.max(glide.at - last);
                last = glide.at;
                assert!(time < 2.0, "it arrives");
            }
            assert_eq!(glide.at, 10.0);
            (time, fastest)
        };
        let (fine, coarse) = (run(0.004), run(0.030));
        assert!((fine.0 - coarse.0).abs() < 0.06, "as long at 250 frames a second as at 33: {fine:?} {coarse:?}");
        assert!(fine.1 < 1.0, "no frame jumps");
        // a stall does not break it
        let mut glide = Glide::new(0.0, EASY);
        glide.goal = 1.0;
        glide.step(30.0);
        assert_eq!(glide.at, 1.0);
    }

    #[test]
    fn a_page_melts_into_the_next() {
        let area = Rect::new(0, 0, 8, 2);
        let page = |text: &str, button: bool| {
            let mut buf = Buffer::empty(area);
            let mut canvas = Canvas { buf: &mut buf };
            canvas.clear();
            canvas.text(0, 0, text, ink(BONE));
            if button {
                canvas.block(0, 2, 3, 2, LIME);
            }
            buf
        };
        let (old, new) = (page("same old", false), page("same new", true));
        let mut melt = Melt::new(&old, area, false);
        let at = |melt: &Melt| {
            let mut buf = new.clone();
            melt.lay(&mut buf);
            buf
        };
        let start = at(&melt);
        assert_eq!((start[(5, 0)].symbol(), start[(5, 0)].fg), ("o", color(BONE)));
        assert!(melt.step(0.054));
        let half = at(&melt);
        assert_eq!(half[(0, 0)], new[(0, 0)], "what stays does not flicker");
        assert!(half[(5, 0)].fg != color(BONE), "the letters change while they are dark");
        let Color::Rgb(r, g, b) = half[(1, 1)].bg else { panic!("a colour") };
        assert!((r, g, b) != LIME && (r, g, b) != INK, "pixels are on their way");
        assert!(!melt.step(0.2));
        assert_eq!(at(&melt), new);
        // resized meanwhile: nothing of the old page is laid over
        let mut other = Buffer::empty(Rect::new(0, 0, 4, 4));
        Melt::new(&old, area, true).lay(&mut other);
        assert_eq!(other, Buffer::empty(Rect::new(0, 0, 4, 4)));
    }
}
