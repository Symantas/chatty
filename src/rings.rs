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
//! cells ([`cast`]) is quick, and is where a ring dissolves into dust.

use std::collections::HashMap;
use std::f32::consts::TAU;
use std::sync::{Arc, Mutex};

use ratatui::layout::Rect;

use crate::crypto::{sha256, PublicIdentity};
use crate::look::{ink, mix, Canvas, Rgb, INK};

type Vector = [f32; 3];

/// The eight bytes a ring is made from.
pub type Seed = [u8; 8];

const SEED_DOMAIN: &[u8] = b"chatty/ring/v1";

/// The seed of the ring of `key`: the same on every computer.
pub fn seed(key: &PublicIdentity) -> Seed {
    let digest = sha256(&[SEED_DOMAIN, key.fingerprint().as_bytes()].concat());
    digest[..8].try_into().expect("eight of 32 bytes")
}

/// What to sculpt.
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

/// How a ring is held: the diagonal it turns about, and by how much.
type Pose = (f32, f32);
const ALONE: Pose = (0.92, -0.66);
const TOWARDS: Pose = (0.92, 0.66);

struct Loop {
    /// The seed, as fractions.
    bytes: [f32; 8],
    lobes: f32,
    twist: f32,
    tube: f32,
    at: (f32, f32),
    size: f32,
    turned: [Vector; 3],
    friend: bool,
    /// Small rings exaggerate their character, or they would all look the same.
    wild: f32,
}

impl Loop {
    fn new(seed: Seed, at: (f32, f32), size: f32, (axis, tilt): Pose, wild: f32, friend: bool) -> Loop {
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
            at,
            size,
            turned: [[c, s, 0.0], [-s * ct, c * ct, st], [s * st, -c * st, ct]],
            friend,
            wild,
        }
    }

    /// The distance from `p` (in pixels) to the ring, and how near `p` is to one of its crests (0 to 1).
    fn distance(&self, p: Vector) -> (f32, f32) {
        let q = [(p[0] - self.at.0) / self.size, (p[1] - self.at.1) / self.size, p[2] / self.size];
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
        (x - self.at.0).hypot(y - self.at.1) < reach
    }
}

/// Rays along each side of a pixel.
const FINE: usize = 4;

#[derive(Clone, Copy, Default)]
struct Light {
    /// 0: nothing there.
    level: f32,
    friend: bool,
}

/// A scene, lit: the light at every point of a rectangle of cells.
pub struct Sculpture {
    /// In cells.
    width: usize,
    height: usize,
    light: Vec<Light>,
}

impl Sculpture {
    /// Sculpt `scene` for a rectangle of `width` by `height` cells.
    pub fn new(scene: Scene, width: u16, height: u16) -> Sculpture {
        let (w, h) = (f32::from(width), f32::from(height) * 2.0);
        let (x, y) = (w / 2.0, h / 2.0);
        let through = |x: f32, y: f32, size: f32, a: Seed, b: Seed, wild: f32, a_friend: bool| {
            let d = 0.60 * size;
            let (dx, dy) = (ALONE.0.cos() * d, ALONE.0.sin() * d);
            vec![Loop::new(a, (x - dx, y - dy), size, ALONE, wild, a_friend), Loop::new(b, (x + dx, y + dy), size, TOWARDS, wild, true)]
        };
        let loops = match scene {
            Scene::One(a) => vec![Loop::new(a, (x, y), (h / 3.7).min(w / 3.0), ALONE, 1.0, false)],
            Scene::Apart(a, b) => {
                let size = (h / 5.4).min(w / 4.2);
                let (dx, dy) = (0.8 * size, 1.12 * size);
                vec![Loop::new(a, (x - dx, y - dy), size, ALONE, 1.0, false), Loop::new(b, (x + dx, y + dy), size, TOWARDS, 1.0, true)]
            }
            Scene::Linked(a, b) => through(x, y, (h / 4.4).min(w / 3.6), a, b, 1.0, false),
            Scene::Beside(a, b) => through(w * 0.72, y, h / 3.4, a, b, 1.0, false),
            Scene::Small(a, friend) => vec![Loop::new(a, (x, y), 3.1, (0.92, 0.3), 2.0, friend)],
            Scene::SmallPair(a, b) => vec![
                Loop::new(a, (x - 1.7, y - 0.9), 2.3, (0.45, -0.6), 2.0, true),
                Loop::new(b, (x + 1.7, y + 0.9), 2.3, (0.45, 0.6), 2.0, true),
            ],
        };
        let mut sculpture = Sculpture { width: width.into(), height: height.into(), light: Vec::new() };
        sculpture.expose(&loops);
        sculpture
    }

    fn expose(&mut self, loops: &[Loop]) {
        let (wide, high) = (self.width * FINE, self.height * 2 * FINE);
        self.light = vec![Light::default(); wide * high];
        if self.light.is_empty() {
            return;
        }
        let threads = if self.light.len() < 10_000 { 1 } else { std::thread::available_parallelism().map_or(2, |n| n.get().clamp(1, 8)) };
        let rows = high.div_ceil(threads);
        std::thread::scope(|scope| {
            for (n, part) in self.light.chunks_mut(rows * wide).enumerate() {
                scope.spawn(move || {
                    for (i, light) in part.iter_mut().enumerate() {
                        let (x, y) = (i % wide, n * rows + i / wide);
                        *light = ray(loops, (x as f32 + 0.5) / FINE as f32, (y as f32 + 0.5) / FINE as f32);
                    }
                });
            }
        });
    }

    /// The light at a point, in pixels.
    fn at(&self, x: f32, y: f32) -> Light {
        if x < 0.0 || y < 0.0 {
            return Light::default();
        }
        let (i, j) = ((x * FINE as f32) as usize, (y * FINE as f32) as usize);
        if i >= self.width * FINE || j >= self.height * 2 * FINE {
            return Light::default();
        }
        self.light[j * self.width * FINE + i]
    }
}

/// Follow one ray into the scene, and light what it meets.
fn ray(loops: &[Loop], x: f32, y: f32) -> Light {
    if !loops.iter().any(|l| l.near(x, y)) {
        return Light::default();
    }
    let nearest = |p: Vector| {
        let mut best = (f32::MAX, 0.0, 0);
        for (i, l) in loops.iter().enumerate() {
            let (distance, crest) = l.distance(p);
            if distance < best.0 {
                best = (distance, crest, i);
            }
        }
        best
    };
    let far = loops.iter().map(|l| l.size).fold(0.0, f32::max) * 1.7;
    let mut z = far;
    let mut hit = None;
    for _ in 0..110 {
        let found = nearest([x, y, z]);
        if found.0 < 0.04 {
            hit = Some(found);
            break;
        }
        z -= found.0;
        if z < -far {
            break;
        }
    }
    let Some((_, crest, who)) = hit else { return Light::default() };
    let e = 0.12;
    let d = |a: f32, b: f32, c: f32| nearest([x + a, y + b, z + c]).0;
    let normal = unit([d(e, 0., 0.) - d(-e, 0., 0.), d(0., e, 0.) - d(0., -e, 0.), d(0., 0., e) - d(0., 0., -e)]);
    // A hard light behind the upper left shoulder, a faint one from below right, and depth.
    let back = dot(normal, unit([-0.75, -0.62, 0.10])).max(0.0);
    let low = dot(normal, unit([0.85, 0.5, 0.15])).max(0.0);
    let facing = normal[2].max(0.0);
    let size = loops[who].size;
    let depth = smoothstep(-size * 1.2, size * 0.9, z);
    // Darker where another surface stands close towards the light.
    let mut open = 1.0f32;
    for t in [1.5, 3.0, 5.0, 8.0] {
        let q = nearest([x - 0.6 * t + normal[0], y - 0.5 * t + normal[1], z + 0.45 * t + normal[2]]).0;
        open = open.min((q * 2.4 / t + 0.25).clamp(0.0, 1.0));
    }
    let level = 0.05
        + 0.62 * back.powf(1.6) * (0.35 + 0.65 * (1.0 - facing)) * open
        + 0.20 * low.powf(2.5)
        + 0.50 * crest.powi(5) * (0.42 + back) * open
        + 0.10 * facing * crest;
    Light { level: (level * (0.35 + 0.75 * depth)).clamp(0.02, 1.0), friend: loops[who].friend }
}

const YOURS: [Rgb; 6] =
    [(0x0b, 0x0c, 0x0d), (0x1b, 0x1e, 0x1c), (0x45, 0x52, 0x1f), (0x9c, 0xcb, 0x1f), (0xc8, 0xff, 0x2e), (0xe8, 0xff, 0x9c)];
const THEIRS: [Rgb; 6] =
    [(0x0b, 0x0b, 0x0f), (0x21, 0x1f, 0x33), (0x4a, 0x40, 0x90), (0x85, 0x70, 0xff), (0xa5, 0x94, 0xff), (0xcf, 0xc6, 0xff)];
/// Away: their dust, without their colour.
const DUST: Rgb = (0x74, 0x7a, 0x83);

fn shade(light: Light, level: f32) -> Rgb {
    let ramp = if light.friend { &THEIRS } else { &YOURS };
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

/// Lay `sculpture` on the cells of `area`, from its top left corner.
///
/// `solid(x, y, friend)`, with x and y in pixels, says how much of it is there:
/// 1 is solid, below about 0.6 it breaks into dust, and 0 is nothing.
pub fn cast(canvas: &mut Canvas, area: Rect, sculpture: &Sculpture, braille: bool, solid: &dyn Fn(f32, f32, bool) -> f32) {
    const FIRM: f32 = 0.62;
    for cy in 0..area.height.min(sculpture.height as u16) {
        for cx in 0..area.width.min(sculpture.width as u16) {
            let (x, y) = (f32::from(cx), f32::from(cy) * 2.0);
            let (px, py) = (i32::from(area.x + cx), i32::from(area.y + cy) * 2);
            let (mx, my) = (x + 0.5, y + 1.0);
            let mut near = sculpture.at(mx, my);
            if near.level == 0.0 {
                for (a, b) in [(-0.4, -0.9), (0.4, -0.9), (-0.4, 0.9), (0.4, 0.9)] {
                    let other = sculpture.at(mx + a, my + b);
                    if other.level > near.level {
                        near = other;
                    }
                }
            }
            let there = solid(mx, my, near.friend);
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
                        let c = pixel(sculpture, x, y + half as f32, 0.62 + 0.38 * smoothstep(FIRM, 1.0, density), 0.0);
                        canvas.pixel(px, py + half, mix(INK, c, smoothstep(0.40, 0.80, density)));
                    }
                }
                continue;
            }
            if density <= 0.0 {
                continue;
            }
            let (mut mask, mut brightest, mut sum, mut count) = (0, Light::default(), 0.0, 0);
            let drift = (1.0 - density / FIRM).max(0.0).powi(2) * 5.0; // the looser, the further a grain drifts
            for (j, row) in DOTS.iter().enumerate() {
                for (i, bit) in row.iter().enumerate() {
                    let (gx, gy) = (x + 0.25 + i as f32 * 0.5, y + 0.25 + j as f32 * 0.5);
                    let still = sculpture.at(gx, gy);
                    if still.level > 0.0 {
                        sum += still.level;
                        count += 1;
                    }
                    let grain = sculpture
                        .at(gx + (smooth(gx / 3.0, gy / 3.0, 11) - 0.5) * drift, gy + (smooth(gx / 3.0, gy / 3.0, 12) - 0.5) * drift);
                    let chance = noise(i32::from(cx) * 2 + i as i32, i32::from(cy) * 4 + j as i32, 3);
                    if grain.level.powf(0.8) * solid(gx, gy, grain.friend) * 2.1 > 0.10 + 0.90 * chance {
                        mask |= 1 << bit;
                        if grain.level > brightest.level {
                            brightest = grain;
                        }
                    }
                }
            }
            if mask != 0 {
                let front = mix(INK, shade(brightest, brightest.level.clamp(0.55, 0.80)), (0.58 + density * 0.6).min(1.0));
                let body =
                    if count < 8 { INK } else { mix(INK, shade(near, (sum / 8.0 * 0.8).min(0.42)), smoothstep(0.46, 0.68, density) * 0.9) };
                canvas.text(px, py / 2, dots(mask, braille).encode_utf8(&mut [0; 4]), ink(front).bg(crate::look::color(body)));
            }
        }
    }
}

/// The colour of one pixel: the average of its rays. `lift` is light added to small rings.
fn pixel(sculpture: &Sculpture, x: f32, y: f32, scale: f32, lift: f32) -> Rgb {
    let mut sum = [0.0f32; 3];
    for j in 0..FINE {
        for i in 0..FINE {
            let light = sculpture.at(x + (i as f32 + 0.5) / FINE as f32, y + (j as f32 + 0.5) / FINE as f32);
            let c = if light.level > 0.0 { shade(light, (light.level * scale + lift).min(1.0)) } else { INK };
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
pub fn seal(canvas: &mut Canvas, x: i32, y: i32, sculpture: &Sculpture, here: bool, braille: bool) {
    for j in 0..sculpture.height as i32 {
        for i in 0..sculpture.width as i32 {
            let (fx, fy) = (i as f32, j as f32 * 2.0);
            if here {
                for half in 0..2 {
                    let c = pixel(sculpture, fx, fy + half as f32, 1.75, 0.06);
                    if c != INK {
                        canvas.pixel(x + i, (y + j) * 2 + half, c);
                    }
                }
                continue;
            }
            let mut mask = 0;
            for (v, row) in DOTS.iter().enumerate() {
                for (u, bit) in row.iter().enumerate() {
                    let light = sculpture.at(fx + 0.25 + u as f32 * 0.5, fy + 0.25 + v as f32 * 0.5);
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

type Wake = Arc<dyn Fn() + Send + Sync>;
type Key = (Scene, u16, u16);
type Shelf = HashMap<Key, Option<Arc<Sculpture>>>;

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

    /// `scene` for `width` by `height` cells, once it is ready.
    pub fn get(&self, scene: Scene, width: u16, height: u16) -> Option<Arc<Sculpture>> {
        let key = (scene, width, height);
        let mut shelf = self.shelf.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = shelf.get(&key) {
            return found.clone();
        }
        if shelf.len() >= KEPT {
            shelf.retain(|_, sculpture| sculpture.is_none());
        }
        let Some(wake) = self.wake.clone() else {
            let made = Arc::new(Sculpture::new(scene, width, height));
            shelf.insert(key, Some(made.clone()));
            return Some(made);
        };
        shelf.insert(key, None);
        drop(shelf);
        let shelf = self.shelf.clone();
        // Without a thread to spare there is no ring: nothing depends on it.
        let _ = std::thread::Builder::new().name("chatty-rings".into()).spawn(move || {
            let made = Arc::new(Sculpture::new(scene, width, height));
            shelf.lock().unwrap_or_else(|e| e.into_inner()).insert(key, Some(made));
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
        cast(&mut canvas, area, &Sculpture::new(Scene::One(A), 24, 14), braille, &|_, _, _| solid);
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
        for scene in [Scene::Linked(A, B), Scene::Apart(A, B), Scene::Beside(A, B)] {
            let s = Sculpture::new(scene, 30, 16);
            assert!(s.light.iter().any(|l| l.level > 0.0 && l.friend) && s.light.iter().any(|l| l.level > 0.0 && !l.friend));
        }
        // no room is not an error
        assert!(Sculpture::new(Scene::Linked(A, B), 0, 0).light.is_empty());
    }

    #[test]
    fn the_gallery_makes_each_once_and_says_when() {
        let (told, ready) = std::sync::mpsc::channel();
        let gallery = Gallery::new(move || {
            let _ = told.send(());
        });
        let wanted = Scene::Small(B, true);
        assert!(gallery.get(wanted, SEAL.0, SEAL.1).is_none());
        ready.recv_timeout(std::time::Duration::from_secs(30)).unwrap();
        let first = gallery.get(wanted, SEAL.0, SEAL.1).unwrap();
        assert!(Arc::ptr_eq(&first, &gallery.get(wanted, SEAL.0, SEAL.1).unwrap()));
        assert!(Gallery::patient().get(wanted, SEAL.0, SEAL.1).is_some());
    }
}
