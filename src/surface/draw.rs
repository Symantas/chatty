// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! From shapes to pixels, on the processor alone: the same on every computer, and nothing of it in a graphics card's
//! memory.
//!
//! A [`Painter`] keeps the pixels of the window and what it drew there. A new list of shapes redraws only where it differs
//! from the last one. Any list is drawn without a fault, however odd its numbers: what is outside is left out.

use std::collections::HashMap;
use std::rc::Rc;

use unicode_normalization::char::compose;
use zeroize::Zeroize;

use super::{colors, text, Area, Shape, Weight};
use crate::look::Rgb;

mod strokes;
#[cfg(test)]
mod tests;

/// How wide the line is where the next letter goes, in points.
const CURSOR: f32 = 1.5;
/// The most that is kept of letters, icons and rings drawn before, in bytes. (More than a busy window at 300 % needs.)
const KEEP: usize = 24 << 20;

/// A part of the window, in pixels, without its last column and row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spot {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Spot {
    fn both(self, other: Spot) -> Spot {
        Spot {
            left: self.left.max(other.left),
            top: self.top.max(other.top),
            right: self.right.min(other.right),
            bottom: self.bottom.min(other.bottom),
        }
    }

    /// The smallest that holds both.
    fn around(self, other: Spot) -> Spot {
        Spot {
            left: self.left.min(other.left),
            top: self.top.min(other.top),
            right: self.right.max(other.right),
            bottom: self.bottom.max(other.bottom),
        }
    }

    fn is_empty(self) -> bool {
        self.left >= self.right || self.top >= self.bottom
    }

    fn wider(self, by: i32) -> Spot {
        Spot { left: self.left - by, top: self.top - by, right: self.right + by, bottom: self.bottom + by }
    }
}

/// How much of each pixel something covers, from 0 to 255, and where its corner is: from the start of a letter on its
/// baseline, or from the corner of an area.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mask {
    pub left: i32,
    pub top: i32,
    pub width: usize,
    /// `width` for each row.
    pub cover: Vec<u8>,
}

/// Where letters come from that Chatty's own font lacks.
pub trait Letters {
    /// `c`, to stand in a space `size` pixels wide. None: a box is drawn for it.
    fn letter(&mut self, c: char, weight: Weight, size: u32) -> Option<Mask>;
}

/// No other letters: each is a box.
pub struct NoOthers;

impl Letters for NoOthers {
    fn letter(&mut self, _: char, _: Weight, _: u32) -> Option<Mask> {
        None
    }
}

/// What was drawn before, to be put down again.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Drawn {
    /// A letter of the own font, by its number, its size in 1/64 pixels, and the thirds of a pixel it stands to the right.
    Letter {
        glyph: u16,
        bold: bool,
        size: u32,
        thirds: u8,
    },
    Other {
        c: char,
        bold: bool,
        size: u32,
    },
    Icon(u8, u32),
    Ring([u8; 8], u32),
    RingLines([u8; 8], u32),
}

/// The pixels of a window, and what is on them.
pub struct Painter {
    width: i32,
    height: i32,
    /// Pixels to a point.
    scale: f32,
    /// Row by row from the top, each 0x00RRGGBB.
    pixels: Vec<u32>,
    shapes: Vec<Shape>,
    /// Whether the cursor shows, as it blinks.
    lit: bool,
    /// Whether all has to be drawn anew.
    stale: bool,
    kept: HashMap<Drawn, Rc<Mask>>,
    kept_bytes: usize,
}

impl Default for Painter {
    fn default() -> Painter {
        Painter {
            width: 0,
            height: 0,
            scale: 1.0,
            pixels: Vec::new(),
            shapes: Vec::new(),
            lit: true,
            stale: true,
            kept: HashMap::new(),
            kept_bytes: 0,
        }
    }
}

impl Painter {
    /// The window has this many pixels now, `dpi` of them to an inch: 96 is 100 %.
    pub fn resize(&mut self, width: u32, height: u32, dpi: u32) {
        let side = |pixels: u32| pixels.min(1 << 14) as i32;
        let scale = dpi.clamp(48, 960) as f32 / 96.0;
        if (side(width), side(height), scale) == (self.width, self.height, self.scale) {
            return;
        }
        if scale != self.scale {
            self.forget_letters();
        }
        (self.width, self.height, self.scale) = (side(width), side(height), scale);
        self.pixels.zeroize();
        self.pixels = vec![0; self.width as usize * self.height as usize];
        self.stale = true;
    }

    pub fn width(&self) -> i32 {
        self.width
    }

    pub fn height(&self) -> i32 {
        self.height
    }

    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    /// Draw `shapes` in place of what was there. Gives where pixels may have changed.
    pub fn show(&mut self, shapes: Vec<Shape>, others: &mut dyn Letters) -> Vec<Spot> {
        let spots = if std::mem::take(&mut self.stale) { vec![self.all()] } else { self.changed(&shapes) };
        self.shapes = shapes;
        self.redraw(&spots, others);
        spots
    }

    /// Show the cursor, or not. Gives where that changed something.
    pub fn blink(&mut self, lit: bool, others: &mut dyn Letters) -> Vec<Spot> {
        if std::mem::replace(&mut self.lit, lit) == lit || self.stale {
            return Vec::new();
        }
        let cursors = self.shapes.iter().filter(|shape| matches!(shape, Shape::Cursor { .. }));
        let spots = apart(cursors.map(|shape| self.reach(shape).both(self.all())).collect());
        self.redraw(&spots, others);
        spots
    }

    /// Forget all: the pixels are black, and no shape, letter or trace of one is left.
    pub fn wipe(&mut self) {
        self.pixels.zeroize();
        self.pixels.resize(self.width as usize * self.height as usize, 0);
        // (what is given back to the allocator is wiped: see `alloc`)
        self.shapes = Vec::new();
        self.forget_letters();
        self.stale = true;
    }

    fn forget_letters(&mut self) {
        self.kept = HashMap::new();
        self.kept_bytes = 0;
    }

    fn all(&self) -> Spot {
        Spot { left: 0, top: 0, right: self.width, bottom: self.height }
    }

    /// Where `new` looks different from what is drawn.
    fn changed(&self, new: &[Shape]) -> Vec<Spot> {
        let old = &self.shapes;
        let same = old.iter().zip(new).take_while(|(a, b)| a == b).count();
        let (old, new) = (&old[same..], &new[same..]);
        let same = old.iter().rev().zip(new.iter().rev()).take_while(|(a, b)| a == b).count();
        let (old, new) = (&old[..old.len() - same], &new[..new.len() - same]);
        let mut spots = Vec::new();
        if old.len() == new.len() {
            for (a, b) in old.iter().zip(new).filter(|(a, b)| a != b) {
                spots.extend([self.reach(a), self.reach(b)]);
            }
        } else {
            spots.extend(old.iter().chain(new).map(|shape| self.reach(shape)));
        }
        apart(spots.into_iter().map(|spot| spot.both(self.all())).collect())
    }

    fn redraw(&mut self, spots: &[Spot], others: &mut dyn Letters) {
        let shapes = std::mem::take(&mut self.shapes);
        for spot in spots {
            self.fill(*spot, [0.0; 4], colors::GROUND, *spot);
            for shape in &shapes {
                if !self.reach(shape).both(*spot).is_empty() {
                    self.draw(shape, *spot, others);
                }
            }
        }
        self.shapes = shapes;
    }

    /// The pixels of `area`. Its sides fall between pixels, so that what touches in points touches here, and nothing blurs.
    fn spot(&self, area: Area) -> Spot {
        let at = |v: i32| (v as f32 * self.scale).round() as i32;
        let span = |from: i16, length: u16| {
            let from = i32::from(from);
            let (start, end) = (at(from), at(from + i32::from(length)));
            (start, if length > 0 { end.max(start + 1) } else { start })
        };
        let ((left, right), (top, bottom)) = (span(area.x, area.width), span(area.y, area.height));
        Spot { left, top, right, bottom }
    }

    /// All that `shape` can touch, or more.
    fn reach(&self, shape: &Shape) -> Spot {
        match shape {
            Shape::Fill { area, .. } | Shape::Outline { area, .. } => self.spot(*area),
            Shape::Icon { area, .. } | Shape::Ring { area, .. } => self.spot(*area).wider(2),
            Shape::Text { x, y, size, weight, within, text, .. } => {
                let wide = i32::from(text::width(text, *size, *weight));
                let (x, y, size) = (i32::from(*x), i32::from(*y), i32::from(*size));
                let at = |v: i32| (v as f32 * self.scale) as i32;
                let line = Spot { left: at(x - size), top: at(y - 2 * size), right: at(x + wide + size), bottom: at(y + size) };
                line.wider(2).both(self.spot(*within))
            }
            Shape::Cursor { x, y, height } => self.cursor(*x, *y, *height),
        }
    }

    fn cursor(&self, x: i16, y: i16, height: u8) -> Spot {
        let mut spot = self.spot(Area { x, y, width: 1, height: height.into() });
        spot.right = spot.left + (CURSOR * self.scale).round().max(1.0) as i32;
        spot
    }

    fn draw(&mut self, shape: &Shape, clip: Spot, others: &mut dyn Letters) {
        match shape {
            Shape::Fill { area, radius, color } => {
                self.fill(self.spot(*area), radius.map(|r| f32::from(r) * self.scale), *color, clip);
            }
            Shape::Outline { area, radius, color } => self.outline(self.spot(*area), f32::from(*radius) * self.scale, *color, clip),
            Shape::Text { x, y, size, weight, color, within, text } => {
                let clip = clip.both(self.spot(*within));
                self.text(text, (*x, *y), (*size, *weight), *color, clip, others);
            }
            Shape::Icon { area, icon, color } => {
                let (spot, side) = self.square(*area);
                let mask = self.kept(Drawn::Icon(*icon as u8, side), || strokes::icon(*icon, side));
                self.put(&mask, spot.left, spot.top, *color, clip);
            }
            Shape::Ring { area, seed, color, lines } => {
                let (spot, side) = self.square(*area);
                let mask = self.kept(Drawn::Ring(*seed, side), || strokes::ring(*seed, side));
                self.put(&mask, spot.left, spot.top, *color, clip);
                if let Some(lines) = lines {
                    let mask = self.kept(Drawn::RingLines(*seed, side), || strokes::ring_lines(*seed, side));
                    self.put(&mask, spot.left, spot.top, *lines, clip);
                }
            }
            Shape::Cursor { x, y, height } => {
                if self.lit {
                    self.fill(self.cursor(*x, *y, *height), [0.0; 4], colors::TEXT, clip);
                }
            }
        }
    }

    /// The largest square in the middle of `area`, and its side. (No icon or ring is larger than the window.)
    fn square(&self, area: Area) -> (Spot, u32) {
        let spot = self.spot(area);
        let (width, height) = (spot.right - spot.left, spot.bottom - spot.top);
        let side = width.min(height).min(self.width.max(self.height)).max(0);
        let (left, top) = (spot.left + (width - side) / 2, spot.top + (height - side) / 2);
        (Spot { left, top, right: left + side, bottom: top + side }, side as u32)
    }

    /// `make` it, or take it as it was made before.
    fn kept(&mut self, what: Drawn, make: impl FnOnce() -> Mask) -> Rc<Mask> {
        if let Some(mask) = self.kept.get(&what) {
            return mask.clone();
        }
        let mask = Rc::new(make());
        if self.kept_bytes + mask.cover.len() > KEEP {
            self.forget_letters();
        }
        self.kept_bytes += mask.cover.len();
        self.kept.insert(what, mask.clone());
        mask
    }

    fn text(&mut self, text: &str, (x, y): (i16, i16), (size, weight): (u8, Weight), color: Rgb, clip: Spot, others: &mut dyn Letters) {
        if size == 0 || clip.is_empty() {
            return;
        }
        let font = text::font(weight);
        let bold = weight == Weight::Bold;
        let pixels = f32::from(size) * self.scale;
        // One size in units of the font; the sum of them stays exact, however long the text.
        let to_pixels = f64::from(pixels) / f64::from(text::units(font));
        let start = f64::from(f32::from(x) * self.scale);
        let base = (f32::from(y) * self.scale).round() as i32;
        let mut units = 0u64;
        let mut letters = text.chars().peekable();
        while let Some(mut c) = letters.next() {
            let at = start + units as f64 * to_pixels;
            let advance = text::advance(font, c);
            units += u64::from(advance);
            // A letter and the mark after it, as the one letter that they are.
            while let Some(whole) = letters.peek().and_then(|&mark| compose(c, mark)).filter(|&whole| font.has_glyph(whole)) {
                letters.next();
                c = whole;
            }
            if at >= f64::from(clip.right) {
                break;
            }
            // Far to the left there may be much to pass over.
            if at + 3.0 * f64::from(pixels) < f64::from(clip.left) || (advance == 0 && !font.has_glyph(c)) || c == ' ' {
                continue;
            }
            let mask = match font.lookup_glyph_index(c) {
                0 => {
                    let size = pixels.round().max(1.0) as u32;
                    self.kept(Drawn::Other { c, bold, size }, || {
                        others.letter(c, weight, size).filter(|mask| fits(mask, size)).unwrap_or_else(|| missing(size))
                    })
                }
                glyph => {
                    let thirds = (at * 3.0).round().rem_euclid(3.0) as u8;
                    self.kept(Drawn::Letter { glyph, bold, size: (pixels * 64.0) as u32, thirds }, || letter(font, glyph, pixels, thirds))
                }
            };
            let left = if font.has_glyph(c) { ((at * 3.0).round() / 3.0).floor() } else { at.round() };
            self.put(&mask, left as i32, base, color, clip);
        }
    }

    /// Lay `color` where `mask` covers.
    fn put(&mut self, mask: &Mask, x: i32, y: i32, color: Rgb, clip: Spot) {
        if mask.width == 0 {
            return;
        }
        let (left, top) = (x + mask.left, y + mask.top);
        for (row, cover) in (top..).zip(mask.cover.chunks_exact(mask.width)) {
            if row < clip.top || row >= clip.bottom {
                continue;
            }
            let from = (clip.left - left).clamp(0, mask.width as i32);
            let to = (clip.right - left).clamp(from, mask.width as i32);
            let start = (row * self.width + left + from) as usize;
            let cover = &cover[from as usize..to as usize];
            if cover.is_empty() {
                continue;
            }
            for (pixel, &cover) in self.pixels[start..].iter_mut().zip(cover) {
                *pixel = blend(*pixel, color, cover);
            }
        }
    }

    /// Fill `spot`, its corners rounded: top left, top right, bottom right, bottom left.
    fn fill(&mut self, spot: Spot, radius: [f32; 4], color: Rgb, clip: Spot) {
        let seen = spot.both(clip);
        if seen.is_empty() {
            return;
        }
        let round = Round::new(spot, radius);
        let plain = pack(color);
        for y in seen.top..seen.bottom {
            // Between the corners of this row all is plain.
            let (from, to) = round.plain(y);
            let (from, to) = (from.clamp(seen.left, seen.right), to.clamp(seen.left, seen.right));
            let to = to.max(from);
            let row = (y * self.width) as usize;
            self.pixels[row + from as usize..row + to as usize].fill(plain);
            for x in (seen.left..from).chain(to..seen.right) {
                let pixel = &mut self.pixels[row + x as usize];
                *pixel = blend(*pixel, color, round.cover(x, y));
            }
        }
    }

    /// The edge of a rounded box, on the inside.
    fn outline(&mut self, spot: Spot, radius: f32, color: Rgb, clip: Spot) {
        let seen = spot.both(clip);
        if seen.is_empty() {
            return;
        }
        let thick = self.scale.round().max(1.0) as i32;
        let (outer, inside) = (Round::new(spot, [radius; 4]), spot.wider(-thick));
        let inner = Round::new(inside, [(outer.radius[0] - thick as f32).max(0.0); 4]);
        for y in seen.top..seen.bottom {
            let (from, to) = if inside.is_empty() || y < inside.top || y >= inside.bottom { (0, 0) } else { inner.plain(y) };
            let row = (y * self.width) as usize;
            for x in seen.left..seen.right {
                if (from..to).contains(&x) {
                    continue;
                }
                let hole = if inside.is_empty() { 0 } else { inner.cover(x, y) };
                let pixel = &mut self.pixels[row + x as usize];
                *pixel = blend(*pixel, color, outer.cover(x, y).saturating_sub(hole));
            }
        }
    }
}

impl Drop for Painter {
    fn drop(&mut self) {
        self.pixels.zeroize();
    }
}

/// A box with round corners.
struct Round {
    spot: Spot,
    radius: [f32; 4],
}

impl Round {
    fn new(spot: Spot, radius: [f32; 4]) -> Round {
        let most = (spot.right - spot.left).min(spot.bottom - spot.top).max(0) as f32 / 2.0;
        Round { spot, radius: radius.map(|r| r.clamp(0.0, most)) }
    }

    /// The columns of row `y` that no corner touches, from and to.
    fn plain(&self, y: i32) -> (i32, i32) {
        let [a, b, c, d] = self.radius;
        let reaches = |top: f32, bottom: f32| {
            let near_top = ((y - self.spot.top) as f32) < top;
            let near_bottom = ((self.spot.bottom - 1 - y) as f32) < bottom;
            f32::max(if near_top { top } else { 0.0 }, if near_bottom { bottom } else { 0.0 }).ceil() as i32
        };
        (self.spot.left + reaches(a, d), self.spot.right - reaches(b, c))
    }

    /// How much of a pixel is inside.
    fn cover(&self, x: i32, y: i32) -> u8 {
        let Spot { left, top, right, bottom } = self.spot;
        if x < left || x >= right || y < top || y >= bottom {
            return 0;
        }
        // How far the middle of the pixel is from the sides next to it.
        let (dx, dy) = (x as f32 + 0.5, y as f32 + 0.5);
        let (from_left, from_right) = (dx - left as f32, right as f32 - dx);
        let (from_top, from_bottom) = (dy - top as f32, bottom as f32 - dy);
        let [a, b, c, d] = self.radius;
        for (radius, side, end) in
            [(a, from_left, from_top), (b, from_right, from_top), (c, from_right, from_bottom), (d, from_left, from_bottom)]
        {
            if side < radius && end < radius {
                let distance = (radius - side).hypot(radius - end);
                return ((radius - distance + 0.5).clamp(0.0, 1.0) * 255.0).round() as u8;
            }
        }
        255
    }
}

/// `spots` without empty ones, and those that overlap or are too many as one.
fn apart(spots: Vec<Spot>) -> Vec<Spot> {
    const MOST: usize = 12;
    let mut out: Vec<Spot> = Vec::new();
    for mut spot in spots.into_iter().filter(|spot| !spot.is_empty()) {
        // (it may grow into one that it did not meet before)
        while let Some(met) = out.iter().position(|other| !other.both(spot).is_empty()) {
            spot = spot.around(out.swap_remove(met));
        }
        out.push(spot);
        if out.len() > MOST {
            let all = out.drain(..).reduce(Spot::around);
            out.extend(all);
        }
    }
    out
}

fn pack((r, g, b): Rgb) -> u32 {
    u32::from(r) << 16 | u32::from(g) << 8 | u32::from(b)
}

fn blend(under: u32, (r, g, b): Rgb, cover: u8) -> u32 {
    match cover {
        0 => under,
        255 => pack((r, g, b)),
        cover => {
            let cover = u32::from(cover);
            let part = |shift: u32, new: u8| {
                let old = under >> shift & 0xff;
                ((old * (255 - cover) + u32::from(new) * cover + 127) / 255) << shift
            };
            part(16, r) | part(8, g) | part(0, b)
        }
    }
}

/// A letter of the own font, `thirds` of a pixel to the right: so letters stand evenly without blurring.
fn letter(font: &fontdue::Font, glyph: u16, pixels: f32, thirds: u8) -> Mask {
    let (metrics, fine) = font.rasterize_indexed_subpixel(glyph, pixels);
    if metrics.width == 0 {
        return Mask::default();
    }
    let width = metrics.width + usize::from(thirds > 0);
    let mut cover = Vec::with_capacity(width * metrics.height);
    for row in fine.chunks_exact(metrics.width * 3) {
        let at = |i: usize| i.checked_sub(thirds.into()).and_then(|i| row.get(i)).map_or(0, |&v| u32::from(v));
        cover.extend((0..width).map(|x| ((at(3 * x) + at(3 * x + 1) + at(3 * x + 2) + 1) / 3) as u8));
    }
    Mask { left: metrics.xmin, top: -(metrics.height as i32) - metrics.ymin, width, cover }
}

/// Whether a letter from elsewhere keeps to its place: it may not hide what stands beside it.
fn fits(mask: &Mask, size: u32) -> bool {
    let (size, rows) = (size as i32, mask.cover.len().checked_div(mask.width).unwrap_or(0));
    let inside = |from: i32, length: usize, least: i32, most: i32| from >= least && length as i64 + i64::from(from) <= i64::from(most);
    mask.width * rows == mask.cover.len() && inside(mask.left, mask.width, 0, size) && inside(mask.top, rows, -2 * size, size)
}

/// A box, for a letter that no font has.
fn missing(size: u32) -> Mask {
    let line = (size / 14).max(1) as usize;
    let (width, height) = ((size as usize * 7 / 10).max(1), (size as usize * 7 / 10).max(1));
    let edge = |at: usize, length: usize| at < line || at + line >= length;
    let cover = (0..width * height).map(|i| if edge(i % width, width) || edge(i / width, height) { 255 } else { 0 }).collect();
    Mask { left: (size as usize - width) as i32 / 2, top: -(height as i32), width, cover }
}
