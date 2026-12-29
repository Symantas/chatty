// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! How wide text is in Chatty's own window, and where its lines end.
//!
//! The part with your keys lays text out and the window part draws it, so both must come to the same widths. They read
//! them here, from the font built into Chatty, and reckon in whole numbers: no computer rounds differently.
//!
//! A character that the font lacks is as wide as `size`, whatever is drawn there: the window part may find it in a font
//! of the system, and fits it in. What goes on top of another letter, or shows nothing, has no width.

use std::ops::Range;
use std::sync::OnceLock;

use fontdue::{Font, FontSettings};
use unicode_width::UnicodeWidthChar;

use super::Weight;

/// Atkinson Hyperlegible Next, under the SIL Open Font License: `assets/AtkinsonHyperlegibleNext-LICENSE.txt`.
/// Its weights 400 and 600.
static REGULAR: &[u8] = include_bytes!("../../assets/AtkinsonHyperlegibleNext-Regular.ttf");
static BOLD: &[u8] = include_bytes!("../../assets/AtkinsonHyperlegibleNext-SemiBold.ttf");

/// The font of a weight, read once.
pub(super) fn font(weight: Weight) -> &'static Font {
    static FONTS: [OnceLock<Font>; 2] = [const { OnceLock::new() }; 2];
    let (font, bytes) = match weight {
        Weight::Regular => (&FONTS[0], REGULAR),
        Weight::Bold => (&FONTS[1], BOLD),
    };
    font.get_or_init(|| {
        let settings = FontSettings { load_substitutions: false, ..FontSettings::default() };
        Font::from_bytes(bytes, settings).expect("the font built into Chatty")
    })
}

/// How far `c` moves the next letter on, in units of the font: there are [`units`] of them in one size.
pub(super) fn advance(font: &Font, c: char) -> u32 {
    if c.width() == Some(0) {
        return 0;
    }
    match font.lookup_glyph_index(c) {
        0 => units(font),
        // At this size the font's own whole numbers come back.
        glyph => font.metrics_indexed(glyph, font.units_per_em()).advance_width as u32,
    }
}

pub(super) fn units(font: &Font) -> u32 {
    font.units_per_em() as u32
}

/// How many points wide `text` is in one line, rounded up.
///
/// What is measured in pieces can be a point wider for each piece: to find where a letter stands, measure all before it.
pub fn width(text: &str, size: u8, weight: Weight) -> u16 {
    let font = font(weight);
    let total: u64 = text.chars().map(|c| u64::from(advance(font, c))).sum();
    let points = (total * u64::from(size)).div_ceil(u64::from(units(font)));
    points.try_into().unwrap_or(u16::MAX)
}

/// Where the lines of `text` begin and end, none of them wider than `width` points: always at least one line.
///
/// A line ends at a space if it can, and inside a word that is too long. The spaces and the line break between two lines
/// belong to neither. A line has at least one character, however narrow the space.
pub fn wrap(text: &str, size: u8, weight: Weight, width: u16) -> Vec<Range<usize>> {
    let font = font(weight);
    let most = u64::from(width) * u64::from(units(font));
    let mut lines = Vec::new();
    let mut start = 0;
    // (`split` rather than `lines`: an empty last line counts too)
    for part in text.split('\n') {
        wrap_one(part.strip_suffix('\r').unwrap_or(part), start, most, &|c| u64::from(advance(font, c)) * u64::from(size), &mut lines);
        start += part.len() + 1;
    }
    lines
}

/// The lines of `text`, which has no line break and begins at `offset` of the whole.
fn wrap_one(text: &str, offset: usize, most: u64, advance: &dyn Fn(char) -> u64, lines: &mut Vec<Range<usize>>) {
    let mut start = 0;
    let mut used = 0;
    // Where this line could end and the next begin, and how wide it was up to there.
    let mut space: Option<(usize, usize, u64)> = None;
    let mut before = None;
    for (at, c) in text.char_indices() {
        let wide = advance(c);
        let after = at + c.len_utf8();
        if c == ' ' {
            // Spaces hang over the edge: they show nothing there.
            space = Some(match space {
                Some((end, next, _)) if next == at => (end, after, used + wide),
                _ => (at, after, used + wide),
            });
        } else {
            // Between two characters of a script that has no spaces, as Chinese, a line may end too.
            if before.is_some_and(|b| breaks_anywhere(b) && (wide > 0)) && breaks_anywhere(c) {
                space = Some((at, at, used));
            }
            if used + wide > most && wide > 0 && at > start {
                let (end, next, until) = match space.take() {
                    Some(space) if space.0 > start => space,
                    _ => (at, at, used),
                };
                lines.push(offset + start..offset + end);
                start = next;
                used -= until;
                // What came after that space is itself too long.
                if used + wide > most && at > start {
                    lines.push(offset + start..offset + at);
                    start = at;
                    used = 0;
                }
            }
        }
        used += wide;
        before = Some(c);
    }
    // Spaces at the very end stay with the last line, for whoever is still typing.
    lines.push(offset + start..offset + text.len());
}

/// Chinese, Japanese and the like, and emoji. (Hangul has spaces, but may break as well.)
fn breaks_anywhere(c: char) -> bool {
    c.width() == Some(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEIGHTS: [Weight; 2] = [Weight::Regular, Weight::Bold];

    fn lines(text: &str, width: u16) -> Vec<&str> {
        wrap(text, 15, Weight::Regular, width).into_iter().map(|line| &text[line]).collect()
    }

    #[test]
    fn the_font_has_every_letter_of_lithuanian_and_its_neighbours() {
        for weight in WEIGHTS {
            for c in "ąčęėįšųūžĄČĘĖĮŠŲŪŽ„“–…€łńśźżāēģīķļņõäöüåß0123456789".chars() {
                assert_ne!(font(weight).lookup_glyph_index(c), 0, "{c}");
            }
        }
    }

    #[test]
    fn widths_add_up() {
        assert_eq!(width("", 15, Weight::Regular), 0);
        let one = width("mmmmmmmmmm", 15, Weight::Regular);
        assert!((100..180).contains(&one), "{one}");
        assert!(width("mmmmmmmmmm", 15, Weight::Bold) > one);
        assert!(width("mmmmmmmmmm", 30, Weight::Regular).abs_diff(one * 2) <= 1);
        assert_eq!(width(&"m".repeat(60_000), 255, Weight::Bold), u16::MAX);
    }

    #[test]
    fn what_the_font_lacks_is_as_wide_as_its_size() {
        for weight in WEIGHTS {
            assert_eq!(width("漢", 15, weight), 15);
            assert_eq!(width("🙂🙂", 13, weight), 26);
            // A joiner and a mark show nothing of their own.
            assert_eq!(width("🙂\u{200d}\u{fe0f}", 13, weight), 13);
            assert_eq!(width("a\u{301}", 15, weight), width("a", 15, weight));
        }
    }

    #[test]
    fn lines_end_at_spaces_which_belong_to_no_line() {
        let text = "Then I will send you the photo";
        let two = width("Then I will", 15, Weight::Regular);
        assert_eq!(lines(text, two), ["Then I will", "send you", "the photo"]);
        assert_eq!(lines("one   two", width("one ", 15, Weight::Regular)), ["one", "two"]);
        assert_eq!(lines("one ", 1000), ["one "]);
    }

    #[test]
    fn a_line_break_ends_a_line_and_an_empty_text_has_one() {
        assert_eq!(lines("", 100), [""]);
        assert_eq!(lines("a\n\nb\r\n", 100), ["a", "", "b", ""]);
    }

    #[test]
    fn a_word_that_is_too_long_goes_on_in_the_next_line() {
        let four = width("mmmm", 15, Weight::Regular);
        assert_eq!(lines("mmmmmmmmm", four), ["mmmm", "mmmm", "m"]);
        assert_eq!(lines("i mmmmmm", four), ["i", "mmmm", "mm"]);
        assert_eq!(lines("abc", 0), ["a", "b", "c"]);
        assert_eq!(lines("漢字漢字", 30), ["漢字", "漢字"]);
        assert_eq!(lines("ab 漢字漢字", width("ab 漢", 15, Weight::Regular)), ["ab 漢", "字漢", "字"]);
    }

    #[test]
    fn every_line_fits_and_nothing_but_spaces_and_breaks_gets_lost() {
        let mut random = 7u64;
        let mut next = |most: usize| {
            random = random.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (random >> 33) as usize % most
        };
        let letters: Vec<char> = "  iimWaž\n\r漢🙂\u{301}\u{200d}-.".chars().collect();
        for _ in 0..3000 {
            let text: String = (0..next(40)).map(|_| letters[next(letters.len())]).collect();
            let most = next(90) as u16;
            let weight = WEIGHTS[next(2)];
            let mut at = 0;
            for line in wrap(&text, 15, weight, most) {
                assert!(line.start >= at && line.end >= line.start, "{text:?}");
                assert!(text[at..line.start].chars().all(|c| " \n\r".contains(c)), "{text:?} lost something before {line:?}");
                let shown = text[line.clone()].trim_end_matches(|c: char| c == ' ' || c.width() == Some(0));
                let letters = shown.chars().filter(|c| c.width() != Some(0)).count();
                assert!(width(shown, 15, weight) <= most || letters <= 1, "{text:?} in {most}: {shown:?}");
                at = line.end;
            }
            assert!(text[at..].chars().all(|c| "\r".contains(c)), "{text:?} lost its end");
        }
    }
}
