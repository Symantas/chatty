// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

use super::*;
use crate::surface::Icon;
use zeroize::Zeroizing;

fn painter(width: u32, height: u32, dpi: u32) -> Painter {
    let mut painter = Painter::default();
    painter.resize(width, height, dpi);
    painter
}

fn area(x: i16, y: i16, width: u16, height: u16) -> Area {
    Area { x, y, width, height }
}

fn fill(area: Area, radius: u8, color: Rgb) -> Shape {
    Shape::Fill { area, radius: [radius; 4], color }
}

fn words(x: i16, y: i16, size: u8, within: Area, text: &str) -> Shape {
    Shape::Text { x, y, size, weight: Weight::Regular, color: colors::TEXT, within, text: Zeroizing::new(text.to_owned()) }
}

const EVERYWHERE: Area = Area { x: i16::MIN, y: i16::MIN, width: u16::MAX, height: u16::MAX };

/// The part of the window where anything but the ground shows.
fn touched(painter: &Painter) -> Option<Spot> {
    let ground = pack(colors::GROUND);
    let at = |i: usize| (i as i32 % painter.width(), i as i32 / painter.width());
    let spots = painter.pixels().iter().enumerate().filter(|(_, p)| **p != ground).map(|(i, _)| at(i));
    spots.map(|(x, y)| Spot { left: x, top: y, right: x + 1, bottom: y + 1 }).reduce(Spot::around)
}

struct Random(u64);

impl Random {
    fn below(&mut self, most: u32) -> u32 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as u32 % most
    }

    fn byte(&mut self) -> u8 {
        self.below(256) as u8
    }

    fn color(&mut self) -> Rgb {
        (self.byte(), self.byte(), self.byte())
    }

    /// In and around a window, or anywhere at all.
    fn area(&mut self, wild: bool) -> Area {
        if wild {
            let mut any = || match self.below(4) {
                0 => 0,
                1 => u16::MAX,
                2 => 1 << 15,
                _ => self.below(1 << 16) as u16,
            };
            Area { x: any() as i16, y: any() as i16, width: any(), height: any() }
        } else {
            Area {
                x: self.below(140) as i16 - 20,
                y: self.below(100) as i16 - 20,
                width: self.below(60) as u16,
                height: self.below(60) as u16,
            }
        }
    }

    fn shape(&mut self, wild: bool) -> Shape {
        const ICONS: [Icon; 9] =
            [Icon::Plus, Icon::Settings, Icon::Lock, Icon::More, Icon::Attach, Icon::Send, Icon::Back, Icon::Tick, Icon::Down];
        const TEXTS: [&str; 6] = ["", "Labas, ąžuole!", "漢🙂", "e\u{301}\u{302}x\u{200d}", "\u{202e}\0\n", "mmmmmmmmmmmmmmmmmmmmmmmmmmm"];
        let (area, color) = (self.area(wild), self.color());
        let small = |random: &mut Random| if wild { random.byte() } else { random.below(20) as u8 };
        match self.below(6) {
            0 => Shape::Fill { area, radius: [(); 4].map(|()| small(self)), color },
            1 => Shape::Outline { area, radius: small(self), color },
            2 => Shape::Text {
                x: area.x,
                y: area.y,
                size: small(self),
                weight: if self.below(2) == 0 { Weight::Regular } else { Weight::Bold },
                color,
                within: self.area(wild),
                text: Zeroizing::new(TEXTS[self.below(6) as usize].to_owned()),
            },
            3 => Shape::Icon { area, icon: ICONS[self.below(9) as usize], color },
            4 => Shape::Ring { area, seed: [(); 8].map(|()| self.byte()), color, lines: (self.below(2) == 0).then(|| self.color()) },
            _ => Shape::Cursor { x: area.x, y: area.y, height: small(self) },
        }
    }
}

#[test]
fn an_area_covers_its_pixels_at_every_scale() {
    for (dpi, spot) in [(96, (10, 20, 40, 25)), (144, (15, 30, 60, 38)), (288, (30, 60, 120, 75))] {
        let mut painter = painter(200, 200, dpi);
        painter.show(vec![fill(area(10, 20, 30, 5), 0, colors::YOU)], &mut NoOthers);
        let (left, top, right, bottom) = spot;
        assert_eq!(touched(&painter), Some(Spot { left, top, right, bottom }), "{dpi}");
        assert_eq!(painter.pixels()[(top * 200 + left) as usize], pack(colors::YOU));
    }
}

#[test]
fn areas_that_touch_leave_no_gap() {
    for dpi in 96..=288 {
        let mut painter = painter(400, 1, dpi);
        let shapes = (0..12).map(|i| fill(area(i * 7, 0, 7, 1), 0, colors::YOU)).collect();
        painter.show(shapes, &mut NoOthers);
        let end = (84.0 * dpi as f32 / 96.0).round() as usize;
        assert!(painter.pixels()[..end].iter().all(|p| *p == pack(colors::YOU)), "{dpi}");
    }
}

#[test]
fn corners_are_round_each_as_told() {
    let mut painter = painter(40, 40, 96);
    let shape = Shape::Fill { area: area(0, 0, 40, 40), radius: [14, 0, 14, 0], color: colors::YOU };
    painter.show(vec![shape], &mut NoOthers);
    let at = |x: usize, y: usize| painter.pixels()[y * 40 + x];
    let (ground, you) = (pack(colors::GROUND), pack(colors::YOU));
    assert_eq!([at(0, 0), at(39, 0), at(39, 39), at(0, 39)], [ground, you, ground, you]);
    assert_eq!([at(20, 0), at(0, 20), at(20, 20)], [you; 3]);
}

#[test]
fn an_outline_is_one_point_wide_and_empty_inside() {
    for (dpi, thick) in [(96, 1), (192, 2)] {
        let mut painter = painter(80, 80, dpi);
        painter.show(vec![Shape::Outline { area: area(0, 0, 40, 40), radius: 6, color: colors::EDGE }], &mut NoOthers);
        let side = 40 * dpi as usize / 96;
        let row = &painter.pixels()[side / 2 * 80..][..side];
        let edge: Vec<usize> = (0..side).filter(|&x| row[x] == pack(colors::EDGE)).collect();
        assert_eq!(edge, (0..thick).chain(side - thick..side).collect::<Vec<_>>());
    }
}

#[test]
fn text_stays_within_its_area_and_its_width() {
    for dpi in [96, 120, 144, 192, 288] {
        let mut painter = painter(900, 200, dpi);
        painter.show(vec![words(10, 30, 15, EVERYWHERE, "Pasiimsiu ir žaidimą")], &mut NoOthers);
        let scale = dpi as f32 / 96.0;
        let end = (10 + text::width("Pasiimsiu ir žaidimą", 15, Weight::Regular)) as f32 * scale;
        let seen = touched(&painter).unwrap();
        assert!((seen.left as f32 - 11.0 * scale).abs() <= 2.0 * scale, "{seen:?}");
        assert!((seen.right as f32 - end).abs() <= 3.0 * scale, "{seen:?} {end}");

        let within = area(20, 20, 30, 8);
        painter.show(vec![words(10, 30, 15, within, "Pasiimsiu ir žaidimą")], &mut NoOthers);
        let (seen, most) = (touched(&painter).unwrap(), painter.spot(within));
        assert_eq!(seen.both(most), seen);
    }
}

#[test]
fn a_letter_and_its_mark_look_like_the_one_letter() {
    let draw = |text: &str| {
        let mut painter = painter(60, 40, 96);
        painter.show(vec![words(5, 30, 20, EVERYWHERE, text)], &mut NoOthers);
        painter.pixels().to_vec()
    };
    assert_eq!(draw("ąčęėįšųūž"), draw("a\u{328}c\u{30c}e\u{328}e\u{307}i\u{328}s\u{30c}u\u{328}u\u{304}z\u{30c}"));
}

#[test]
fn a_letter_that_the_font_lacks_comes_from_elsewhere_and_keeps_to_its_place() {
    struct Elsewhere(Vec<(char, u32)>, Mask);
    impl Letters for Elsewhere {
        fn letter(&mut self, c: char, _: Weight, size: u32) -> Option<Mask> {
            self.0.push((c, size));
            Some(self.1.clone())
        }
    }
    let full = |size: i32| Mask { left: 0, top: -size, width: size as usize, cover: vec![255; (size * size) as usize] };
    let mut painter = painter(200, 100, 192);
    let mut others = Elsewhere(vec![], full(30));
    painter.show(vec![words(10, 30, 15, EVERYWHERE, "漢漢")], &mut others);
    assert_eq!(others.0, [('漢', 30)], "each is asked for once");
    assert_eq!(touched(&painter), Some(Spot { left: 20, top: 30, right: 80, bottom: 60 }));

    // One that is too large is not drawn over what stands beside it.
    painter.wipe();
    painter.show(vec![words(10, 30, 15, EVERYWHERE, "漢")], &mut Elsewhere(vec![], full(40)));
    let seen = touched(&painter).unwrap();
    assert!(seen.left >= 20 && seen.right <= 50, "{seen:?}");
}

#[test]
fn every_icon_shows_and_stays_in_its_area() {
    for icon in [Icon::Plus, Icon::Settings, Icon::Lock, Icon::More, Icon::Attach, Icon::Send, Icon::Back, Icon::Tick, Icon::Down] {
        for side in [10, 20, 60] {
            let mask = strokes::icon(icon, side);
            assert_eq!(mask.cover.len(), (side * side) as usize);
            assert!(mask.cover.iter().any(|c| *c > 60), "{icon:?} {side}");
        }
        let mask = strokes::icon(icon, 66);
        let edge = (0..66).flat_map(|i| [i, 65 * 66 + i, i * 66, i * 66 + 65]);
        assert!(edge.into_iter().all(|i| mask.cover[i] == 0), "{icon:?} touches its edge");
    }
}

#[test]
fn a_ring_is_the_same_each_time_and_another_for_another_key() {
    let ring = |seed: [u8; 8]| strokes::ring(seed, 36).cover;
    assert_eq!(ring([9; 8]), ring([9; 8]));
    for i in 0..5 {
        let mut other = [9; 8];
        other[i] = 200;
        assert_ne!(ring([9; 8]), ring(other), "byte {i}");
    }
    // The widest that a key can give stays inside.
    for i in 0..5 {
        let mut seed = [255; 8];
        seed[0] = i;
        seed[4] = i * 50;
        let ring = strokes::ring(seed, 64).cover;
        assert!((0..64).flat_map(|i| [i, 63 * 64 + i, i * 64, i * 64 + 63]).all(|i| ring[i] == 0));
    }
}

#[test]
fn drawing_only_what_changed_comes_to_the_same_as_drawing_all() {
    let mut random = Random(3);
    for dpi in [96, 120, 144, 288] {
        let mut kept = painter(150, 110, dpi);
        let mut shapes: Vec<Shape> = Vec::new();
        for round in 0..150 {
            for _ in 0..1 + random.below(3) {
                let at = random.below(shapes.len() as u32 + 1) as usize;
                match random.below(3) {
                    0 if at < shapes.len() => drop(shapes.remove(at)),
                    1 if at < shapes.len() => shapes[at] = random.shape(false),
                    _ if shapes.len() < 14 => shapes.insert(at, random.shape(false)),
                    _ => {}
                }
            }
            let before = kept.pixels().to_vec();
            let first = round == 0;
            let lit = random.below(2) == 0;
            let mut spots = kept.show(shapes.clone(), &mut NoOthers);
            spots.extend(kept.blink(lit, &mut NoOthers));
            let mut anew = painter(150, 110, dpi);
            anew.lit = lit;
            anew.show(shapes.clone(), &mut NoOthers);
            assert!(kept.pixels() == anew.pixels(), "round {round} at {dpi}: {shapes:?}");
            // What changed is where it says.
            let told = |i: usize| {
                spots.iter().any(|s| (s.left..s.right).contains(&(i as i32 % 150)) && (s.top..s.bottom).contains(&(i as i32 / 150)))
            };
            assert!(first || (0..before.len()).all(|i| before[i] == kept.pixels()[i] || told(i)), "round {round} at {dpi}");
        }
    }
}

#[test]
fn a_changed_letter_redraws_a_small_part() {
    let mut painter = painter(960, 640, 96);
    let shapes = |typed: &str| vec![fill(area(236, 0, 724, 640), 0, colors::PANEL), words(300, 610, 15, EVERYWHERE, typed)];
    assert_eq!(painter.show(shapes("a"), &mut NoOthers).len(), 1);
    let spots = painter.show(shapes("ab"), &mut NoOthers);
    assert!(spots.iter().all(|s| s.bottom - s.top < 80 && s.right - s.left < 100), "{spots:?}");
    assert!(painter.show(shapes("ab"), &mut NoOthers).is_empty());
}

#[test]
fn odd_numbers_do_no_harm() {
    let mut random = Random(11);
    for _ in 0..400 {
        let mut painter = painter(random.below(90), random.below(90), 96 + random.below(200));
        let shapes = (0..3).map(|_| random.shape(true)).collect();
        painter.show(shapes, &mut NoOthers);
        painter.blink(false, &mut NoOthers);
    }
    let mut painter = painter(u32::MAX, 1, u32::MAX);
    painter.show(vec![random.shape(true)], &mut NoOthers);
}

#[test]
fn wiping_leaves_no_pixel_shape_or_letter() {
    let mut painter = painter(200, 60, 96);
    let shapes = vec![fill(EVERYWHERE, 0, colors::PANEL), words(10, 30, 15, EVERYWHERE, "secret")];
    painter.show(shapes.clone(), &mut NoOthers);
    let drawn = painter.pixels().to_vec();
    painter.wipe();
    assert!(painter.pixels().iter().all(|p| *p == 0));
    assert!(painter.shapes.is_empty() && painter.kept.is_empty());
    assert_eq!(painter.show(shapes, &mut NoOthers), [painter.all()], "all is drawn anew");
    assert!(painter.pixels() == drawn);
}

// ---- whole screens, against pictures kept in tests/pictures ----

/// The chat of the design, laid out by hand.
fn chat() -> Vec<Shape> {
    let ring = |x: i16, y: i16, seed: u8, color: Rgb, name: &str| {
        let letter = width_middle(name, 16, Weight::Bold);
        [
            Shape::Ring { area: area(x, y, 34, 34), seed: [seed, 90, seed.wrapping_mul(7), 40, seed, 0, 0, 0], color, lines: None },
            line(x + 17 - letter, y + 23, 16, Weight::Bold, colors::INK, name),
        ]
    };
    let mut shapes = vec![fill(area(244, 0, 716, 584), 0, colors::PANEL), fill(area(0, 56, 244, 56), 0, colors::PANEL)];
    shapes.push(line(16, 34, 15, Weight::Bold, colors::TEXT, "Chats"));
    for (x, icon) in [(134, Icon::Plus), (170, Icon::Settings), (206, Icon::Lock), (920, Icon::More)] {
        shapes.push(Shape::Icon { area: area(x, 18, 20, 20), icon, color: colors::QUIET });
    }
    let chats = [
        ("Bob", "Ok, waiting", 0x8f, (0x8f, 0xab, 0xc0)),
        ("Carol", "Which door is it?", 0x21, (0xc9, 0x9a, 0xa0)),
        ("Friends", "Mantas: see you all there", 0x5d, (0xc8, 0xb2, 0x7c)),
        ("Mantas", "Offline", 0x33, (0x9a, 0x9c, 0x94)),
    ];
    for (y, (name, last, seed, color)) in (56..).step_by(56).zip(chats) {
        let new = name == "Carol";
        shapes.extend(ring(16, y + 11, seed, color, &name[..1]));
        shapes.push(line(62, y + 23, 15, if new { Weight::Bold } else { Weight::Regular }, colors::TEXT, name));
        shapes.push(line(62, y + 42, 13, Weight::Regular, if new { colors::TEXT } else { colors::QUIET }, last));
    }
    shapes.push(line(219, 145, 15, Weight::Bold, colors::YOU_WORD, "2"));
    shapes.push(line(264, 34, 16, Weight::Bold, colors::TEXT, "Bob"));
    shapes.push(line(303, 33, 13, Weight::Regular, colors::QUIET, "Online, verified"));
    let mut y = 222;
    for (me, text, time) in [
        (false, "Pizza at 8?", "20:14"),
        (true, "Yes! Pasiimsiu ir žaidimą.", "20:15"),
        (false, "Carol is coming too, she is bringing the big table.", "20:15"),
        (true, "Then I will send you the photo of the old one so she knows the size.", "20:16"),
    ] {
        let lines = text::wrap(text, 15, Weight::Regular, 396);
        let widest = lines.iter().map(|l| text::width(&text[l.clone()], 15, Weight::Regular)).max().unwrap();
        let end = text::width(&text[lines.last().unwrap().clone()], 15, Weight::Regular) + 10;
        let wide = 24 + widest.max(end + text::width(time, 12, Weight::Regular));
        let high = 14 + 21 * lines.len() as u16;
        let x = if me { 940 - wide as i16 } else { 264 };
        let (radius, color) = if me { ([12, 12, 3, 12], colors::YOU) } else { ([12, 12, 12, 3], colors::RAISED) };
        shapes.push(Shape::Fill { area: area(x, y, wide, high), radius, color });
        for (i, l) in (0i16..).zip(&lines) {
            shapes.push(line(x + 12, y + 22 + 21 * i, 15, Weight::Regular, colors::TEXT, &text[l.clone()]));
        }
        shapes.push(line(x + 12 + end as i16, y + high as i16 - 13, 12, Weight::Regular, colors::QUIET, time));
        y += high as i16 + 12;
    }
    shapes.push(Shape::Icon { area: area(264, 602, 20, 20), icon: Icon::Attach, color: colors::QUIET });
    shapes.push(line(302, 617, 15, Weight::Regular, colors::QUIET, "Write to Bob"));
    shapes.push(Shape::Cursor { x: 301, y: 602, height: 20 });
    shapes.push(Shape::Icon { area: area(920, 602, 20, 20), icon: Icon::Send, color: colors::YOU_WORD });
    shapes
}

fn locked() -> Vec<Shape> {
    let seed = [181, 60, 90, 20, 200, 0, 0, 0];
    vec![
        Shape::Ring { area: area(30, 20, 88, 88), seed, color: colors::YOU_WORD, lines: Some(colors::INK) },
        line(30, 145, 22, Weight::Bold, colors::TEXT, "Chatty is locked"),
        line(30, 171, 15, Weight::Regular, colors::QUIET, "2 new messages are waiting."),
        line(30, 208, 15, Weight::Regular, colors::TEXT, "Passphrase"),
        Shape::Outline { area: area(30, 220, 300, 36), radius: 6, color: colors::EDGE },
        fill(area(30, 272, 69, 36), 6, colors::YOU_WORD),
        line(46, 295, 15, Weight::Bold, colors::INK, "Open"),
    ]
}

fn line(x: i16, y: i16, size: u8, weight: Weight, color: Rgb, text: &str) -> Shape {
    Shape::Text { x, y, size, weight, color, within: EVERYWHERE, text: Zeroizing::new(text.to_owned()) }
}

fn width_middle(text: &str, size: u8, weight: Weight) -> i16 {
    text::width(text, size, weight) as i16 / 2
}

#[test]
fn whole_screens_look_as_in_the_kept_pictures() {
    for (name, shapes, width, height, dpi) in [("chat", chat(), 960, 640, 96), ("locked", locked(), 540, 480, 144)] {
        let mut painter = painter(width, height, dpi);
        painter.show(shapes, &mut NoOthers);
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pictures").join(name).with_extension("qoi");
        let kept = std::fs::read(&path).map(|file| qoi::read(&file)).unwrap_or_default();
        // (a computer may round the last bit of a sine another way)
        let near = |a: u32, b: u32| [16, 8, 0].iter().all(|s| (a >> s & 0xff).abs_diff(b >> s & 0xff) <= 2);
        let same = kept.len() == painter.pixels().len() && kept.iter().zip(painter.pixels()).all(|(a, b)| near(*a, *b));
        if !same {
            let new = std::env::temp_dir().join(name).with_extension("qoi");
            std::fs::write(&new, qoi::write(width, height, painter.pixels())).unwrap();
            panic!("{name} looks different. If it should: look at {} and put it in place of {}", new.display(), path.display());
        }
    }
}

/// The "Quite OK Image" format (qoiformat.org), which many viewers open: only the parts that a screen needs.
mod qoi {
    fn slot(p: u32) -> usize {
        let (r, g, b) = (p >> 16 & 0xff, p >> 8 & 0xff, p & 0xff);
        ((r * 3 + g * 5 + b * 7 + 255 * 11) % 64) as usize
    }

    pub fn write(width: u32, height: u32, pixels: &[u32]) -> Vec<u8> {
        let mut out = b"qoif".to_vec();
        out.extend([width.to_be_bytes(), height.to_be_bytes()].concat());
        out.extend([3, 0]);
        // (no pixel is this before it was seen)
        let (mut seen, mut last, mut run) = ([u32::MAX; 64], 0, 0u8);
        for (i, &p) in pixels.iter().enumerate() {
            if p == last {
                run += 1;
                if run == 62 || i + 1 == pixels.len() {
                    out.push(0xc0 | (run - 1));
                    run = 0;
                }
                continue;
            }
            if run > 0 {
                out.push(0xc0 | (run - 1));
                run = 0;
            }
            if seen[slot(p)] == p {
                out.push(slot(p) as u8);
            } else {
                seen[slot(p)] = p;
                out.extend([0xfe, (p >> 16) as u8, (p >> 8) as u8, p as u8]);
            }
            last = p;
        }
        out.extend([0, 0, 0, 0, 0, 0, 0, 1]);
        out
    }

    /// What [`write`] wrote.
    pub fn read(file: &[u8]) -> Vec<u32> {
        let (mut pixels, mut seen, mut last) = (Vec::new(), [0; 64], 0);
        let mut bytes = file[14..file.len() - 8].iter().map(|b| u32::from(*b));
        while let Some(byte) = bytes.next() {
            match byte {
                0xfe => {
                    let mut next = || bytes.next().unwrap();
                    last = next() << 16 | next() << 8 | next();
                    seen[slot(last)] = last;
                    pixels.push(last);
                }
                0..0x40 => {
                    last = seen[byte as usize];
                    pixels.push(last);
                }
                0xc0..0xfe => pixels.extend(std::iter::repeat_n(last, (byte & 0x3f) as usize + 1)),
                other => panic!("{other:#x} is not written"),
            }
        }
        pixels
    }
}
