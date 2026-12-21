// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A key, as a ring of light.
//!
//! Every key has a ring of its own: a closed, twisted, fluted loop whose every
//! proportion is read from the key. Yours is lime and your friends' are violet;
//! before a key exists there is only dust, and when two people have compared
//! their numbers, their rings link.
//!
//! A ring is decoration, never proof: two keys can look alike. What friends
//! compare is the safety number.
//!
//! The ring is a real solid (a signed distance, marched along each ray) with a
//! hard light behind its shoulder. That takes a moment, so [`Gallery`] sculpts
//! each ring once, in a thread of its own; laying the light on the terminal's
//! cells ([`cast`]) is quick, and is where a ring dissolves into dust. A
//! sculpture knows how deep each of its points lies, so rings can be moved
//! ([`Moving`]) and pass through each other without being sculpted again.

use std::collections::HashMap;
use std::f32::consts::TAU;
use std::sync::{Arc, Mutex};

use ratatui::layout::Rect;

use crate::crypto::{sha256, PublicIdentity};
use crate::look::{ink, mix, Canvas, Rgb, INK};
use crate::motion::{Glide, EASY};

type Vector = [f32; 3];

/// The eight bytes a ring is made from.
pub type Seed = [u8; 8];

const SEED_DOMAIN: &[u8] = b"chatty/ring/v1";

/// The seed of the ring of `key`: the same on every computer.
pub fn seed(key: &PublicIdentity) -> Seed {
    let digest = sha256(&[SEED_DOMAIN, key.fingerprint().as_bytes()].concat());
    digest[..8].try_into().expect("eight of 32 bytes")
}

/// How a ring is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Hold {
    /// Alone, or yours in a pair.
    Away,
    /// Turned to meet it.
    Towards,
    /// In a list: small rings exaggerate their character, or they would all look the same.
    Small,
    SmallAway,
    SmallTowards,
}

impl Hold {
    /// The diagonal the ring turns about, by how much, and how wild it is.
    fn pose(self) -> (f32, f32, f32) {
        match self {
            Hold::Away => (0.92, -0.66, 1.0),
            Hold::Towards => (0.92, 0.66, 1.0),
            Hold::Small => (0.92, 0.3, 2.0),
            Hold::SmallAway => (0.45, -0.6, 2.0),
            Hold::SmallTowards => (0.45, 0.6, 2.0),
        }
    }
}

/// What to sculpt: a ring, for a size of about `size` pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Form {
    pub seed: Seed,
    pub hold: Hold,
    pub size: u16,
}

/// Where a ring goes: its middle and its size, in pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Place {
    pub form: Form,
    pub friend: bool,
    pub x: f32,
    pub y: f32,
    pub size: f32,
    /// How much of it is there (see [`cast`]).
    pub solid: f32,
}

/// What to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scene {
    /// One ring, large.
    One(Seed),
    /// You above, a friend below, apart.
    Apart(Seed, Seed),
    /// The two rings through each other.
    Linked(Seed, Seed),
    /// The same, larger than the space there is: the edge of the chat window.
    Beside(Seed, Seed),
    /// A small ring, for a list: a friend's, or yours.
    Small(Seed, bool),
    /// Two small rings linked: a group.
    SmallPair(Seed, Seed),
}

impl Scene {
    /// Where its rings go in a space of `width` by `height` cells.
    pub fn places(self, width: u16, height: u16) -> Vec<Place> {
        let (w, h) = (f32::from(width), f32::from(height) * 2.0);
        let (x, y) = (w / 2.0, h / 2.0);
        // Rings of a window are sculpted once, for the largest they get there.
        let most = |size: f32| size.ceil().max(1.0) as u16;
        let place = |seed: Seed, hold: Hold, friend: bool, x: f32, y: f32, size: f32, largest: f32| Place {
            form: Form { seed, hold, size: most(largest) },
            friend,
            x,
            y,
            size,
            solid: 1.1,
        };
        let one = (h / 3.7).min(w / 3.0);
        let pair = |a: Seed, b: Seed, x: f32, dx: f32, dy: f32, size: f32, largest: f32| {
            vec![place(a, Hold::Away, false, x - dx, y - dy, size, largest), place(b, Hold::Towards, true, x + dx, y + dy, size, largest)]
        };
        const ALONG: f32 = 0.92; // the diagonal linked rings lie on
        let through = |a: Seed, b: Seed, x: f32, size: f32, largest: f32| {
            let d = 0.60 * size;
            pair(a, b, x, ALONG.cos() * d, ALONG.sin() * d, size, largest)
        };
        match self {
            Scene::One(a) => vec![place(a, Hold::Away, false, x, y, one, one)],
            Scene::Apart(a, b) => {
                let size = (h / 5.4).min(w / 4.2);
                pair(a, b, x, 0.8 * size, 1.12 * size, size, one)
            }
            Scene::Linked(a, b) => through(a, b, x, (h / 4.4).min(w / 3.6), one),
            Scene::Beside(a, b) => through(a, b, w * 0.72, h / 3.4, h / 3.4),
            Scene::Small(a, friend) => vec![place(a, Hold::Small, friend, x, y, 3.1, 3.1)],
            Scene::SmallPair(a, b) => vec![
                place(a, Hold::SmallAway, true, x - 1.7, y - 0.9, 2.3, 2.3),
                place(b, Hold::SmallTowards, true, x + 1.7, y + 0.9, 2.3, 2.3),
            ],
        }
    }
}

fn smoothstep(a: f32, b: f32, x: f32) -> f32 {
    let t = ((x - a) / (b - a)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn dot(a: Vector, b: Vector) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

fn unit(a: Vector) -> Vector {
    let length = dot(a, a).sqrt().max(1e-6);
    [a[0] / length, a[1] / length, a[2] / length]
}

/// Cheap noise in 0..1, the same every time.
fn noise(x: i32, y: i32, salt: i32) -> f32 {
    let n = x.wrapping_mul(374_761_393).wrapping_add(y.wrapping_mul(668_265_263)).wrapping_add(salt.wrapping_mul(1_274_126_177));
    let n = (n ^ (n >> 13)).wrapping_mul(1_274_126_177);
    ((n ^ (n >> 16)) & 0xffff) as f32 / 65535.0
}

/// Noise without steps.
fn smooth(x: f32, y: f32, salt: i32) -> f32 {
    let (ix, iy) = (x.floor(), y.floor());
    let ease = |t: f32| t * t * (3.0 - 2.0 * t);
    let (fx, fy) = (ease(x - ix), ease(y - iy));
    let at = |a: i32, b: i32| noise(ix as i32 + a, iy as i32 + b, salt);
    let row = |b: i32| at(0, b) + (at(1, b) - at(0, b)) * fx;
    row(0) + (row(1) - row(0)) * fy
}

/// How far a ring reaches, in times its size.
const REACH: f32 = 1.80;

struct Loop {
    /// The seed, as fractions.
    bytes: [f32; 8],
    lobes: f32,
    twist: f32,
    tube: f32,
    size: f32,
    turned: [Vector; 3],
    wild: f32,
}

impl Loop {
    fn new(form: Form) -> Loop {
        let (seed, (axis, tilt, wild)) = (form.seed, form.hold.pose());
        let bytes = seed.map(|b| f32::from(b) / 255.0);
        let lobes = 3.0 + f32::from(seed[0] % 3);
        let turns = 3.0 + f32::from(seed[1] % 5);
        let sign = if seed[2] & 1 == 0 { 1.0 } else { -1.0 };
        let (s, c, st, ct) = (axis.sin(), axis.cos(), tilt.sin(), tilt.cos());
        Loop {
            bytes,
            lobes,
            twist: sign * turns / lobes,
            tube: (0.30 + bytes[3] * 0.07) / wild.sqrt(),
            size: f32::from(form.size),
            turned: [[c, s, 0.0], [-s * ct, c * ct, st], [s * st, -c * st, ct]],
            wild,
        }
    }

    /// The distance from `p` (in pixels) to the ring, and how near `p` is to one of its crests (0 to 1).
    fn distance(&self, p: Vector) -> (f32, f32) {
        let q = p.map(|v| v / self.size);
        let l = [dot(self.turned[0], q), dot(self.turned[1], q), dot(self.turned[2], q)];
        let b = &self.bytes;
        let around = l[1].atan2(l[0]);
        let radius = 1.0
            + self.wild * (b[4] * 0.14 + 0.02) * (2.0 * around + b[5] * TAU).cos()
            + self.wild * (b[6] * 0.10) * (3.0 * around + b[7] * TAU).cos();
        let height = 0.16 * (2.0 * around + b[2] * TAU).cos();
        let (u, v) = (l[0].hypot(l[1]) - radius, l[2] - height);
        let crest = 0.5 + 0.5 * (self.lobes * (v.atan2(u) + self.twist * around)).cos();
        let swell = 1.0 + 0.28 * (around + b[1] * TAU).cos();
        let thickness = self.tube * swell * (0.60 + 0.46 * crest * crest.sqrt());
        ((u.hypot(v) - thickness) * self.size * 0.5, crest)
    }

    /// Whether a ray at (x, y) can meet the ring at all.
    fn near(&self, x: f32, y: f32) -> bool {
        let reach = self.size * (1.0 + 0.26 * self.wild + 0.51);
        x.hypot(y) < reach
    }
}

/// Rays along each side of a pixel.
const FINE: usize = 4;

#[derive(Clone, Copy, Default)]
struct Light {
    /// 0: nothing there.
    level: f32,
    /// How near it is, in times the ring's size.
    near: f32,
}

/// A ring, lit: the light at every point of a square around it.
pub struct Sculpture {
    /// Points along a side.
    side: usize,
    light: Vec<Light>,
}

impl Sculpture {
    pub fn new(form: Form) -> Sculpture {
        // Small ones have few pixels, so they get more rays each.
        let fine = if form.size < 8 { FINE * 2 } else { FINE };
        let side = (f32::from(form.size) * REACH * 2.0).ceil() as usize * fine;
        let ring = Loop::new(form);
        let mut light = vec![Light::default(); side * side];
        let threads = if light.len() < 10_000 { 1 } else { std::thread::available_parallelism().map_or(2, |n| n.get().clamp(1, 8)) };
        let rows = side.div_ceil(threads).max(1);
        let step = 2.0 * REACH * ring.size / side as f32;
        std::thread::scope(|scope| {
            for (n, part) in light.chunks_mut(rows * side).enumerate() {
                let ring = &ring;
                scope.spawn(move || {
                    let at = |i: usize| (i as f32 + 0.5) * step - REACH * ring.size;
                    for (i, light) in part.iter_mut().enumerate() {
                        *light = ray(ring, at(i % side), at(n * rows + i / side));
                    }
                });
            }
        });
        Sculpture { side, light }
    }

    /// The light at a point, from the ring's middle and in times its size.
    fn at(&self, x: f32, y: f32) -> Light {
        let index = |v: f32| (v + REACH) / (2.0 * REACH) * self.side as f32;
        let (i, j) = (index(x), index(y));
        if i < 0.0 || j < 0.0 || i >= self.side as f32 || j >= self.side as f32 {
            return Light::default();
        }
        self.light[j as usize * self.side + i as usize]
    }
}

/// A ring and where it is: what a window draws.
pub struct Placed {
    pub sculpture: Arc<Sculpture>,
    pub place: Place,
}

/// What is seen at a point: the light of the ring in front.
#[derive(Clone, Copy, Default)]
struct Seen {
    level: f32,
    friend: bool,
    solid: f32,
}

/// More of a ring than this, and it is solid; less, and it is dust.
const FIRM: f32 = 0.62;

fn seen(rings: &[Placed], x: f32, y: f32) -> Seen {
    // Dust hides nothing: a solid ring is seen through it.
    let (mut front, mut nearest) = (Seen::default(), (false, f32::MIN));
    for Placed { sculpture, place } in rings {
        let light = sculpture.at((x - place.x) / place.size, (y - place.y) / place.size);
        let near = (place.solid > FIRM, light.near * place.size);
        if light.level > 0.0 && near > nearest {
            (front, nearest) = (Seen { level: light.level, friend: place.friend, solid: place.solid }, near);
        }
    }
    front
}

/// Follow one ray into the scene, and light what it meets.
fn ray(ring: &Loop, x: f32, y: f32) -> Light {
    if !ring.near(x, y) {
        return Light::default();
    }
    let far = ring.size * 1.7;
    let mut z = far;
    let mut hit = None;
    for _ in 0..110 {
        let found = ring.distance([x, y, z]);
        if found.0 < 0.04 {
            hit = Some(found);
            break;
        }
        z -= found.0;
        if z < -far {
            break;
        }
    }
    let Some((_, crest)) = hit else { return Light::default() };
    let e = 0.12;
    let d = |a: f32, b: f32, c: f32| ring.distance([x + a, y + b, z + c]).0;
    let normal = unit([d(e, 0., 0.) - d(-e, 0., 0.), d(0., e, 0.) - d(0., -e, 0.), d(0., 0., e) - d(0., 0., -e)]);
    // A hard light behind the upper left shoulder, a faint one from below right, and depth.
    let back = dot(normal, unit([-0.75, -0.62, 0.10])).max(0.0);
    let low = dot(normal, unit([0.85, 0.5, 0.15])).max(0.0);
    let facing = normal[2].max(0.0);
    let size = ring.size;
    let depth = smoothstep(-size * 1.2, size * 0.9, z);
    // Darker where another surface stands close towards the light.
    let mut open = 1.0f32;
    for t in [1.5, 3.0, 5.0, 8.0] {
        let q = ring.distance([x - 0.6 * t + normal[0], y - 0.5 * t + normal[1], z + 0.45 * t + normal[2]]).0;
        open = open.min((q * 2.4 / t + 0.25).clamp(0.0, 1.0));
    }
    let level = 0.05
        + 0.62 * back.powf(1.6) * (0.35 + 0.65 * (1.0 - facing)) * open
        + 0.20 * low.powf(2.5)
        + 0.50 * crest.powi(5) * (0.42 + back) * open
        + 0.10 * facing * crest;
    Light { level: (level * (0.35 + 0.75 * depth)).clamp(0.02, 1.0), near: z / size }
}

const YOURS: [Rgb; 6] =
    [(0x0b, 0x0c, 0x0d), (0x1b, 0x1e, 0x1c), (0x45, 0x52, 0x1f), (0x9c, 0xcb, 0x1f), (0xc8, 0xff, 0x2e), (0xe8, 0xff, 0x9c)];
const THEIRS: [Rgb; 6] =
    [(0x0b, 0x0b, 0x0f), (0x21, 0x1f, 0x33), (0x4a, 0x40, 0x90), (0x85, 0x70, 0xff), (0xa5, 0x94, 0xff), (0xcf, 0xc6, 0xff)];
/// Away: their dust, without their colour.
const DUST: Rgb = (0x74, 0x7a, 0x83);

fn shade(friend: bool, level: f32) -> Rgb {
    let ramp = if friend { &THEIRS } else { &YOURS };
    let t = level.clamp(0.0, 0.9999) * (ramp.len() - 1) as f32;
    mix(ramp[t as usize], ramp[t as usize + 1], t.fract())
}

/// The dots of a braille cell: the bit of each, by row and column.
const DOTS: [[u32; 2]; 4] = [[0, 3], [1, 4], [2, 5], [6, 7]];

/// Dots of a braille cell as text; where the font may lack them, a plain dot.
fn dots(mask: u32, braille: bool) -> char {
    if braille {
        char::from_u32(0x2800 + mask).unwrap_or(' ')
    } else {
        '·'
    }
}

/// Lay `rings` on the cells of `area`, from its top left corner.
///
/// How solid each is says how much of it is there: 1 is solid, below about 0.6
/// it breaks into dust, and 0 is nothing. `most(x)` is the most there may be of
/// any at a column.
pub fn cast(canvas: &mut Canvas, area: Rect, rings: &[Placed], braille: bool, most: &dyn Fn(f32) -> f32) {
    if rings.is_empty() {
        return;
    }
    for cy in 0..area.height {
        for cx in 0..area.width {
            let (x, y) = (f32::from(cx), f32::from(cy) * 2.0);
            let (px, py) = (i32::from(area.x + cx), i32::from(area.y + cy) * 2);
            let (mx, my) = (x + 0.5, y + 1.0);
            let mut near = seen(rings, mx, my);
            if near.level == 0.0 {
                for (a, b) in [(-0.4, -0.9), (0.4, -0.9), (-0.4, 0.9), (0.4, 0.9)] {
                    let other = seen(rings, mx + a, my + b);
                    if other.level > near.level {
                        near = other;
                    }
                }
            }
            let limit = most(mx);
            // Beside a ring there may be grains drifting off it.
            let there = if near.level > 0.0 { near.solid } else { rings.iter().map(|r| r.place.solid).fold(0.0, f32::max) }.min(limit);
            if there <= 0.0 {
                continue;
            }
            // The edge between solid and dust is uneven.
            let mut density = there + (smooth(mx / 5.0, my / 5.0, 4) - 0.5) * 0.16;
            if there > 0.3 && there < 0.98 {
                density += (smooth(mx / 9.0, my / 8.0, 21) - 0.5) * 0.7 * (1.0 - there) + (noise(cx.into(), cy.into(), 6) - 0.5) * 0.06;
            }
            if density > FIRM {
                if near.level > 0.0 {
                    for half in 0..2 {
                        let c = pixel(rings, there, x, y + half as f32, 0.62 + 0.38 * smoothstep(FIRM, 1.0, density), 0.0);
                        canvas.pixel(px, py + half, mix(INK, c, smoothstep(0.40, 0.80, density)));
                    }
                }
                continue;
            }
            if density <= 0.0 {
                continue;
            }
            let (mut mask, mut brightest, mut sum, mut count) = (0, Seen::default(), 0.0, 0);
            let drift = (1.0 - density / FIRM).max(0.0).powi(2) * 5.0; // the looser, the further a grain drifts
            for (j, row) in DOTS.iter().enumerate() {
                for (i, bit) in row.iter().enumerate() {
                    let (gx, gy) = (x + 0.25 + i as f32 * 0.5, y + 0.25 + j as f32 * 0.5);
                    let still = seen(rings, gx, gy);
                    if still.level > 0.0 {
                        sum += still.level;
                        count += 1;
                    }
                    let grain = seen(
                        rings,
                        gx + (smooth(gx / 3.0, gy / 3.0, 11) - 0.5) * drift,
                        gy + (smooth(gx / 3.0, gy / 3.0, 12) - 0.5) * drift,
                    );
                    let chance = noise(i32::from(cx) * 2 + i as i32, i32::from(cy) * 4 + j as i32, 3);
                    if grain.level.powf(0.8) * grain.solid.min(limit) * 2.1 > 0.10 + 0.90 * chance {
                        mask |= 1 << bit;
                        if grain.level > brightest.level {
                            brightest = grain;
                        }
                    }
                }
            }
            if mask != 0 {
                let front = mix(INK, shade(brightest.friend, brightest.level.clamp(0.55, 0.80)), (0.58 + density * 0.6).min(1.0));
                let body = if count < 8 {
                    INK
                } else {
                    mix(INK, shade(near.friend, (sum / 8.0 * 0.8).min(0.42)), smoothstep(0.46, 0.68, density) * 0.9)
                };
                canvas.text(px, py / 2, dots(mask, braille).encode_utf8(&mut [0; 4]), ink(front).bg(crate::look::color(body)));
            }
        }
    }
}

/// The colour of one pixel: the average of its rays. `lift` is light added to small rings.
fn pixel(rings: &[Placed], there: f32, x: f32, y: f32, scale: f32, lift: f32) -> Rgb {
    let mut sum = [0.0f32; 3];
    for j in 0..FINE {
        for i in 0..FINE {
            let light = seen(rings, x + (i as f32 + 0.5) / FINE as f32, y + (j as f32 + 0.5) / FINE as f32);
            // (the dust of another ring has no part in a solid one)
            let c = if light.level > 0.0 && light.solid + 0.25 > there {
                shade(light.friend, (light.level * scale + lift).min(1.0))
            } else {
                INK
            };
            sum[0] += f32::from(c.0);
            sum[1] += f32::from(c.1);
            sum[2] += f32::from(c.2);
        }
    }
    let [r, g, b] = sum.map(|v| (v / (FINE * FINE) as f32) as u8);
    (r, g, b)
}

/// The size of a small ring, in cells.
pub const SEAL: (u16, u16) = (10, 4);

/// Lay a small ring at `x`, `y` (in cells): solid, or, for someone away, only its dust.
pub fn seal(canvas: &mut Canvas, x: i32, y: i32, rings: &[Placed], here: bool, braille: bool) {
    for j in 0..i32::from(SEAL.1) {
        for i in 0..i32::from(SEAL.0) {
            let (fx, fy) = (i as f32, j as f32 * 2.0);
            if here {
                for half in 0..2 {
                    let c = pixel(rings, 0.0, fx, fy + half as f32, 1.75, 0.06);
                    if c != INK {
                        canvas.pixel(x + i, (y + j) * 2 + half, c);
                    }
                }
                continue;
            }
            let mut mask = 0;
            for (v, row) in DOTS.iter().enumerate() {
                for (u, bit) in row.iter().enumerate() {
                    let light = seen(rings, fx + 0.25 + u as f32 * 0.5, fy + 0.25 + v as f32 * 0.5);
                    if light.level > 0.10 + 0.35 * noise(i * 2 + u as i32, j * 4 + v as i32, 8) {
                        mask |= 1 << bit;
                    }
                }
            }
            if mask != 0 {
                canvas.text(x + i, y + j, dots(mask, braille).encode_utf8(&mut [0; 4]), ink(DUST));
            }
        }
    }
}

/// Rings on their way: when what is shown changes, those that stay glide to
/// their new places, others dissolve, and new ones gather from dust.
#[derive(Default)]
pub struct Moving {
    space: (u16, u16),
    rings: Vec<Mover>,
}

struct Mover {
    place: Place,
    /// Where it is: x, y and size; and how much of it there is.
    at: [Glide; 3],
    solid: Glide,
    /// As it was last seen. None: not sculpted yet, and it gathers only then.
    sculpture: Option<Arc<Sculpture>>,
}

impl Moving {
    /// Go to `places`, in a space of `width` by `height` cells. `still`: be there at once.
    pub fn show(&mut self, places: &[Place], width: u16, height: u16, still: bool) {
        if self.space != (width, height) {
            // Everything has another size now: nothing to glide from.
            self.space = (width, height);
            self.rings.retain(|ring| ring.solid.goal > 0.0);
            for ring in &mut self.rings {
                if let Some(place) = places.iter().find(|p| ring.is(p)) {
                    ring.place = *place;
                    ring.at = Mover::at(place);
                }
            }
        }
        for ring in &mut self.rings {
            match places.iter().find(|p| ring.is(p)) {
                Some(place) => {
                    ring.place = *place;
                    for (glide, goal) in ring.at.iter_mut().zip([place.x, place.y, place.size]) {
                        glide.goal = goal;
                    }
                    ring.solid.goal = place.solid;
                }
                None => ring.solid.goal = 0.0,
            }
        }
        for place in places {
            if !self.rings.iter().any(|ring| ring.is(place)) {
                let solid = Glide::from_to(0.0, place.solid, EASY);
                self.rings.push(Mover { place: *place, at: Mover::at(place), solid, sculpture: None });
            }
        }
        if still {
            for ring in &mut self.rings {
                ring.at.iter_mut().for_each(Glide::rest);
                ring.solid.rest();
            }
        }
        self.rings.retain(|ring| ring.solid.moving() || ring.solid.goal > 0.0);
    }

    /// The same rings in another space, `by` cells further to the right: from there they glide on.
    pub fn carry(&mut self, by: f32, width: u16, height: u16) {
        self.space = (width, height);
        for ring in &mut self.rings {
            ring.at[0].at += by;
            ring.at[0].goal += by;
        }
    }

    /// Go on for `dt` seconds; whether anything still moves.
    pub fn step(&mut self, dt: f32) -> bool {
        let mut moving = false;
        for ring in self.rings.iter_mut().filter(|ring| ring.sculpture.is_some()) {
            for glide in &mut ring.at {
                moving |= glide.step(dt);
            }
            moving |= ring.solid.step(dt);
        }
        moving
    }

    /// The rings as they are now: those that are sculpted.
    pub fn now(&mut self, gallery: &Gallery) -> Vec<Placed> {
        let mut now = Vec::new();
        for ring in &mut self.rings {
            // Until it is sculpted for its new size, the one there is will do.
            ring.sculpture = gallery.get(ring.place.form).or(ring.sculpture.take());
            if let Some(sculpture) = ring.sculpture.clone() {
                let [x, y, size] = ring.at.map(|glide| glide.at);
                now.push(Placed { sculpture, place: Place { x, y, size, solid: ring.solid.at, ..ring.place } });
            }
        }
        now
    }
}

impl Mover {
    fn at(place: &Place) -> [Glide; 3] {
        [place.x, place.y, place.size].map(|v| Glide::new(v, EASY))
    }

    fn is(&self, place: &Place) -> bool {
        (self.place.form.seed, self.place.form.hold) == (place.form.seed, place.form.hold)
    }
}

type Wake = Arc<dyn Fn() + Send + Sync>;
type Shelf = HashMap<Form, Option<Arc<Sculpture>>>;

/// How many sculptures are kept: resizing a window asks for one of each size on the way.
const KEPT: usize = 64;

/// The sculptures of a window: each made once, in the background.
#[derive(Clone)]
pub struct Gallery {
    /// None: being made.
    shelf: Arc<Mutex<Shelf>>,
    /// Called when one is ready, so the window draws it. None: they are made
    /// while you wait.
    wake: Option<Wake>,
}

impl Gallery {
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> Gallery {
        Gallery { shelf: Arc::default(), wake: Some(Arc::new(wake)) }
    }

    /// One that is never late: for windows that are drawn once, and tests.
    pub fn patient() -> Gallery {
        Gallery { shelf: Arc::default(), wake: None }
    }

    /// Whether one is still being made.
    pub fn busy(&self) -> bool {
        self.shelf.lock().unwrap_or_else(|e| e.into_inner()).values().any(Option::is_none)
    }

    /// The rings of `scene` in `width` by `height` cells, in their places: those that are ready.
    pub fn placed(&self, scene: Scene, width: u16, height: u16) -> Vec<Placed> {
        let places = scene.places(width, height).into_iter();
        places.filter_map(|place| Some(Placed { sculpture: self.get(place.form)?, place })).collect()
    }

    /// A ring, once it is ready.
    pub fn get(&self, form: Form) -> Option<Arc<Sculpture>> {
        let mut shelf = self.shelf.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = shelf.get(&form) {
            return found.clone();
        }
        if shelf.len() >= KEPT {
            shelf.retain(|_, sculpture| sculpture.is_none());
        }
        let Some(wake) = self.wake.clone() else {
            let made = Arc::new(Sculpture::new(form));
            shelf.insert(form, Some(made.clone()));
            return Some(made);
        };
        shelf.insert(form, None);
        drop(shelf);
        let shelf = self.shelf.clone();
        // Without a thread to spare there is no ring: nothing depends on it.
        let _ = std::thread::Builder::new().name("chatty-rings".into()).spawn(move || {
            let made = Arc::new(Sculpture::new(form));
            shelf.lock().unwrap_or_else(|e| e.into_inner()).insert(form, Some(made));
            wake();
        });
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Identity;
    use ratatui::buffer::Buffer;

    const A: Seed = [0x5e, 0x21, 0xa7, 0xc3, 0x48, 0xd9, 0x0b, 0x64];
    const B: Seed = [0x3f, 0x9a, 0x81, 0xc4, 0xd0, 0x7e, 0x52, 0xb6];

    fn drawn(braille: bool, solid: f32) -> Buffer {
        let area = Rect::new(0, 0, 24, 14);
        let mut buf = Buffer::empty(area);
        let mut canvas = Canvas { buf: &mut buf };
        canvas.clear();
        let mut rings = Gallery::patient().placed(Scene::One(A), 24, 14);
        rings[0].place.solid = solid;
        cast(&mut canvas, area, &rings, braille, &|_| 1.1);
        buf
    }

    #[test]
    fn a_key_has_a_ring_of_its_own() {
        let (a, b) = (Identity::generate(), Identity::generate());
        assert_eq!(seed(a.public()), seed(a.public()));
        assert_ne!(seed(a.public()), seed(b.public()));
    }

    #[test]
    fn a_ring_is_solid_or_dust_or_nothing() {
        let has = |buf: &Buffer, wanted: fn(&str) -> bool| buf.content.iter().filter(|c| wanted(c.symbol())).count();
        let solid = drawn(true, 1.0);
        assert!(has(&solid, |s| s == "▀") > 60);
        assert_eq!(solid[(12, 7)].symbol(), " ", "a ring is open in the middle");
        let braille = |s: &str| s.chars().all(|c| ('\u{2801}'..='\u{28ff}').contains(&c));
        let dust = drawn(true, 0.24);
        assert!(has(&dust, braille) > 5 && has(&dust, |s| s == "▀") == 0);
        // where the font may lack braille, plain dots
        let plain = drawn(false, 0.24);
        assert!(has(&plain, braille) == 0 && has(&plain, |s| s == "·") > 5);
        assert!(drawn(true, 0.0).content.iter().all(|c| c.symbol() == " "));
    }

    #[test]
    fn yours_and_theirs_are_both_in_a_linked_pair() {
        let gallery = Gallery::patient();
        for scene in [Scene::Linked(A, B), Scene::Apart(A, B), Scene::Beside(A, B)] {
            let rings = gallery.placed(scene, 30, 16);
            let points: Vec<Seen> = (0..960).map(|i| seen(&rings, (i % 30) as f32, (i / 30) as f32)).collect();
            assert!(points.iter().any(|l| l.level > 0.0 && l.friend) && points.iter().any(|l| l.level > 0.0 && !l.friend));
        }
        // no room is not an error
        let mut buf = Buffer::empty(Rect::new(0, 0, 2, 2));
        cast(&mut Canvas { buf: &mut buf }, Rect::new(0, 0, 0, 0), &gallery.placed(Scene::Linked(A, B), 0, 0), true, &|_| 1.1);
    }

    #[test]
    fn linked_rings_go_through_each_other() {
        // Where the two cross, now one is in front and now the other.
        let rings = Gallery::patient().placed(Scene::Linked(A, B), 40, 24);
        let (mine, theirs) = rings.split_at(1);
        let (mut front, mut behind) = (0, 0);
        for i in 0..40 * 48 {
            let (x, y) = ((i % 40) as f32, (i / 40) as f32);
            if seen(mine, x, y).level > 0.0 && seen(theirs, x, y).level > 0.0 {
                *(if seen(&rings, x, y).friend { &mut front } else { &mut behind }) += 1;
            }
        }
        assert!(front > 5 && behind > 5, "{front} {behind}");
    }

    #[test]
    fn rings_glide_into_their_link_and_a_stranger_s_dissolves() {
        let gallery = Gallery::patient();
        let mut moving = Moving::default();
        let show = |moving: &mut Moving, scene: Scene, still| moving.show(&scene.places(60, 34), 60, 34, still);
        show(&mut moving, Scene::Apart(A, B), true);
        let apart = moving.now(&gallery);
        show(&mut moving, Scene::Linked(A, B), false);
        assert_eq!(moving.now(&gallery)[0].place, apart[0].place, "it starts from where it was");
        assert!(moving.step(0.1));
        let linked = Scene::Linked(A, B).places(60, 34);
        let halfway = moving.now(&gallery)[0].place;
        assert!(halfway.x > apart[0].place.x && halfway.x < linked[0].x, "{halfway:?}");
        while moving.step(0.02) {}
        assert_eq!(moving.now(&gallery).iter().map(|r| r.place).collect::<Vec<_>>(), linked);
        // another friend: theirs gathers while this one dissolves
        show(&mut moving, Scene::Linked(A, [9; 8]), false);
        moving.now(&gallery);
        moving.step(0.15);
        let solid: Vec<f32> = moving.now(&gallery).iter().map(|r| r.place.solid).collect();
        assert!(solid.len() == 3 && solid[0] == 1.1 && solid[1] < 1.1 && solid[2] > 0.0, "{solid:?}");
        while moving.step(0.02) {}
        show(&mut moving, Scene::Linked(A, [9; 8]), false);
        assert_eq!(moving.now(&gallery).len(), 2);
    }

    #[test]
    fn the_gallery_makes_each_once_and_says_when() {
        let (told, ready) = std::sync::mpsc::channel();
        let gallery = Gallery::new(move || {
            let _ = told.send(());
        });
        let wanted = Scene::Small(B, true).places(SEAL.0, SEAL.1)[0].form;
        assert!(gallery.get(wanted).is_none());
        ready.recv_timeout(std::time::Duration::from_secs(30)).unwrap();
        let first = gallery.get(wanted).unwrap();
        assert!(Arc::ptr_eq(&first, &gallery.get(wanted).unwrap()));
        assert!(Gallery::patient().get(wanted).is_some());
    }

    /// `cargo test --release how_long -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn how_long_a_ring_takes() {
        let area = Rect::new(0, 0, 64, 34);
        let start = std::time::Instant::now();
        let rings = Gallery::patient().placed(Scene::Linked(A, B), 64, 34);
        println!("two sculptures: {:?}", start.elapsed());
        for solid in [0.3, 1.1] {
            let start = std::time::Instant::now();
            for _ in 0..20 {
                let mut buf = Buffer::empty(area);
                cast(&mut Canvas { buf: &mut buf }, area, &rings, true, &|_| solid);
            }
            println!("a frame at {solid}: {:?}", start.elapsed() / 20);
        }
    }
}
