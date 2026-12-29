// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What is drawn with a pen: icons, and the rings of keys.

use std::f32::consts::{PI, TAU};

use super::Mask;
use crate::surface::Icon;

type Point = (f32, f32);

/// A step of the pen from where it is.
#[derive(Clone, Copy)]
enum To {
    Line(f32, f32),
    /// Two points that pull, and the end: a cubic Bézier curve.
    Curve([Point; 3]),
}
use To::{Curve, Line};

type Path = (Point, &'static [To]);

/// Icons are drawn on 24 by 24.
const ICON_SIDE: f32 = 24.0;
const LINE: f32 = 1.7;

const PLUS: &[Path] = &[((12.0, 5.5), &[Line(12.0, 18.5)]), ((5.5, 12.0), &[Line(18.5, 12.0)])];
/// A gear.
const SETTINGS: &[Path] = &[
    (
        (10.92, 3.77),
        &[
            Line(13.08, 3.77),
            Line(13.50, 5.98),
            Line(15.19, 6.69),
            Line(17.05, 5.42),
            Line(18.58, 6.95),
            Line(17.31, 8.81),
            Line(18.02, 10.50),
            Line(20.23, 10.92),
            Line(20.23, 13.08),
            Line(18.02, 13.50),
            Line(17.31, 15.19),
            Line(18.58, 17.05),
            Line(17.05, 18.58),
            Line(15.19, 17.31),
            Line(13.50, 18.02),
            Line(13.08, 20.23),
            Line(10.92, 20.23),
            Line(10.50, 18.02),
            Line(8.81, 17.31),
            Line(6.95, 18.58),
            Line(5.42, 17.05),
            Line(6.69, 15.19),
            Line(5.98, 13.50),
            Line(3.77, 13.08),
            Line(3.77, 10.92),
            Line(5.98, 10.50),
            Line(6.69, 8.81),
            Line(5.42, 6.95),
            Line(6.95, 5.42),
            Line(8.81, 6.69),
            Line(10.50, 5.98),
            Line(10.92, 3.77),
        ],
    ),
    (
        (12.00, 9.40),
        &[
            Curve([(13.44, 9.40), (14.60, 10.56), (14.60, 12.00)]),
            Curve([(14.60, 13.44), (13.44, 14.60), (12.00, 14.60)]),
            Curve([(10.56, 14.60), (9.40, 13.44), (9.40, 12.00)]),
            Curve([(9.40, 10.56), (10.56, 9.40), (12.00, 9.40)]),
        ],
    ),
];
const LOCK: &[Path] = &[
    ((6.0, 11.0), &[Line(18.0, 11.0), Line(18.0, 19.5), Line(6.0, 19.5), Line(6.0, 11.0)]),
    (
        (8.5, 11.0),
        &[
            Line(8.5, 8.0),
            Curve([(8.5, 6.07), (10.07, 4.5), (12.0, 4.5)]),
            Curve([(13.93, 4.5), (15.5, 6.07), (15.5, 8.0)]),
            Line(15.5, 11.0),
        ],
    ),
];
const MORE: &[Path] = &[((5.5, 12.0), &[Line(5.5, 12.0)]), ((12.0, 12.0), &[Line(12.0, 12.0)]), ((18.5, 12.0), &[Line(18.5, 12.0)])];
const ATTACH: &[Path] = &[(
    (19.5, 11.0),
    &[
        Line(11.5, 19.0),
        Curve([(9.65, 20.85), (6.65, 20.85), (4.8, 19.0)]),
        Curve([(2.95, 17.15), (2.95, 14.15), (4.8, 12.3)]),
        Line(13.0, 4.2),
        Curve([(14.22, 2.98), (16.18, 2.98), (17.4, 4.2)]),
        Curve([(18.62, 5.42), (18.62, 7.38), (17.4, 8.6)]),
        Line(9.5, 16.5),
        Curve([(8.89, 17.11), (7.91, 17.11), (7.3, 16.5)]),
        Curve([(6.69, 15.89), (6.69, 14.91), (7.3, 14.3)]),
        Line(14.5, 7.0),
    ],
)];
const SEND: &[Path] = &[((12.0, 19.0), &[Line(12.0, 5.5)]), ((6.0, 11.0), &[Line(12.0, 5.0), Line(18.0, 11.0)])];
const BACK: &[Path] = &[((14.5, 5.5), &[Line(8.0, 12.0), Line(14.5, 18.5)])];
const TICK: &[Path] = &[((5.5, 12.5), &[Line(10.0, 17.0), Line(18.5, 7.5)])];
const DOWN: &[Path] = &[((8.0, 10.0), &[Line(12.0, 14.0), Line(16.0, 10.0)])];

/// An icon, `side` pixels wide and high.
pub(super) fn icon(icon: Icon, side: u32) -> Mask {
    let (paths, line) = match icon {
        Icon::Plus => (PLUS, LINE),
        Icon::Settings => (SETTINGS, LINE),
        Icon::Lock => (LOCK, LINE),
        Icon::More => (MORE, 3.0),
        Icon::Attach => (ATTACH, LINE),
        Icon::Send => (SEND, LINE),
        Icon::Back => (BACK, LINE),
        Icon::Tick => (TICK, LINE),
        Icon::Down => (DOWN, LINE),
    };
    let scale = side as f32 / ICON_SIDE;
    let mut sheet = Sheet::new(side);
    for (start, steps) in paths {
        let points: Vec<Point> = flat(*start, steps).into_iter().map(|(x, y)| (x * scale, y * scale)).collect();
        sheet.stroke(&points, line * scale);
    }
    Mask { left: 0, top: 0, width: side as usize, cover: sheet.cover }
}

/// A path as short straight lines.
fn flat(start: Point, steps: &[To]) -> Vec<Point> {
    const PIECES: u16 = 12;
    let mut points = vec![start];
    let mut from = start;
    for step in steps {
        match *step {
            Line(x, y) => from = (x, y),
            Curve([a, b, end]) => {
                for i in 1..PIECES {
                    let t = f32::from(i) / f32::from(PIECES);
                    let s = 1.0 - t;
                    let at = |from: f32, a: f32, b: f32, end: f32| {
                        s * s * s * from + 3.0 * s * s * t * a + 3.0 * s * t * t * b + t * t * t * end
                    };
                    points.push((at(from.0, a.0, b.0, end.0), at(from.1, a.1, b.1, end.1)));
                }
                from = end;
            }
        }
        points.push(from);
    }
    points
}

/// The outline of a key's ring: how far it is from its middle, all around. Its waves, their depth, how flat it is and
/// how it lies are read from the key.
struct Outline {
    waves: f32,
    depth: f32,
    flat: f32,
    flat_at: f32,
    turned: f32,
}

impl Outline {
    fn of(seed: [u8; 8]) -> Outline {
        let part = |byte: u8| f32::from(byte) / 255.0;
        Outline {
            waves: f32::from(5 + seed[0] % 5),
            depth: 0.05 + part(seed[1]) * 0.05,
            flat: part(seed[2]) * 0.05,
            flat_at: part(seed[3]) * TAU,
            turned: part(seed[4]) * PI,
        }
    }

    /// The radius at an angle, in parts of the side. `size` is 1 for the edge, less for the smaller outlines inside it: these
    /// are less wavy, and turned a little.
    fn radius(&self, angle: f32, size: f32) -> f32 {
        let t = angle - self.turned;
        let wave = self.depth * size * (self.waves * t + (1.0 - size) * 2.2).cos();
        0.47 * size * (1.0 + wave + self.flat * (2.0 * t + self.flat_at).cos()) / (1.0 + self.depth + self.flat)
    }
}

/// Each pixel of a square, `side` pixels wide, by its angle and distance from the middle.
fn around(side: u32, mut cover: impl FnMut(f32, f32) -> f32) -> Mask {
    let side = side as usize;
    let half = side as f32 / 2.0;
    let mut pixel = |i: usize| {
        let (x, y) = ((i % side) as f32 + 0.5 - half, (i / side) as f32 + 0.5 - half);
        (cover(y.atan2(x), x.hypot(y)).clamp(0.0, 1.0) * 255.0).round() as u8
    };
    Mask { left: 0, top: 0, width: side, cover: (0..side * side).map(&mut pixel).collect() }
}

/// The ring of a key, filled, `side` pixels wide and high.
pub(super) fn ring(seed: [u8; 8], side: u32) -> Mask {
    let outline = Outline::of(seed);
    around(side, |angle, distance| outline.radius(angle, 1.0) * side as f32 - distance + 0.5)
}

/// The lines that are cut into a large ring: its own outline a few times, each smaller.
pub(super) fn ring_lines(seed: [u8; 8], side: u32) -> Mask {
    const SIZES: [f32; 4] = [0.86, 0.73, 0.6, 0.47];
    const WIDE: f32 = 0.016;
    const STRONG: f32 = 0.75;
    let outline = Outline::of(seed);
    let wide = WIDE * side as f32;
    around(side, |angle, distance| {
        let from = |size: f32| (outline.radius(angle, size) * side as f32 - distance).abs();
        let nearest = SIZES.into_iter().map(from).fold(f32::MAX, f32::min);
        (wide.max(1.0) / 2.0 + 0.5 - nearest).clamp(0.0, 1.0) * wide.min(1.0) * STRONG
    })
}

/// A square of pixels to draw lines on.
struct Sheet {
    side: usize,
    cover: Vec<u8>,
}

impl Sheet {
    fn new(side: u32) -> Sheet {
        let side = side as usize;
        Sheet { side, cover: vec![0; side * side] }
    }

    /// A line through `points`, `wide` pixels wide, its ends and corners round. Where it crosses itself it gets no stronger.
    fn stroke(&mut self, points: &[Point], wide: f32) {
        // A line thinner than a pixel is a fainter one.
        let (half, strong) = (wide.max(1.0) / 2.0, wide.min(1.0));
        let reach = half + 0.5;
        for pair in points.windows(2) {
            let ((ax, ay), (bx, by)) = (pair[0], pair[1]);
            let (dx, dy) = (bx - ax, by - ay);
            let length = (dx * dx + dy * dy).max(1e-9);
            let range = |a: f32, b: f32| {
                let from = (a.min(b) - reach).floor().max(0.0) as usize;
                from..((a.max(b) + reach).ceil().max(0.0) as usize).min(self.side)
            };
            for y in range(ay, by) {
                for x in range(ax, bx) {
                    let (px, py) = (x as f32 + 0.5 - ax, y as f32 + 0.5 - ay);
                    let t = ((px * dx + py * dy) / length).clamp(0.0, 1.0);
                    let distance = (px - t * dx).hypot(py - t * dy);
                    let cover = ((reach - distance).clamp(0.0, 1.0) * strong * 255.0).round() as u8;
                    let pixel = &mut self.cover[y * self.side + x];
                    *pixel = cover.max(*pixel);
                }
            }
        }
    }
}
