// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the numbers in Windows' messages mean: keys, letters, the wheel and places. Nothing here asks Windows.

use secret_input::{KeyCode, KeyEvent, KeyModifiers};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;

/// How far one notch of a wheel turns, as Windows counts, and how many points that is.
const NOTCH: i32 = 120;
const NOTCH_POINTS: i32 = 60;

/// What pressing a key means, if it is not for the letters it types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Press {
    Key(KeyEvent),
    Paste,
}

/// `key` and `long`: those of WM_KEYDOWN and WM_SYSKEYDOWN. `held`: the keys held with it.
/// None: what it types comes as letters, or it is for Windows, or for nobody.
pub fn press(key: u16, long: isize, held: KeyModifiers) -> Option<Press> {
    let only_control = held.contains(KeyModifiers::CONTROL) && !held.contains(KeyModifiers::ALT);
    let code = match key {
        VK_V if only_control => return Some(Press::Paste),
        VK_INSERT if held == KeyModifiers::SHIFT => return Some(Press::Paste),
        // Alt and a number type a letter once Alt is let go. Without Num Lock its keys are arrows and so on, but not the
        // ones that keyboards have besides, which are marked.
        VK_PRIOR..=VK_DOWN | VK_INSERT if held == KeyModifiers::ALT && long & (1 << 24) == 0 => return None,
        VK_F4 if held.contains(KeyModifiers::ALT) => return None, // closes the window
        VK_RETURN => KeyCode::Enter,
        VK_TAB if held.contains(KeyModifiers::SHIFT) => KeyCode::BackTab,
        VK_TAB => KeyCode::Tab,
        VK_BACK => KeyCode::Backspace,
        VK_DELETE => KeyCode::Delete,
        VK_INSERT => KeyCode::Insert,
        VK_ESCAPE => KeyCode::Esc,
        VK_LEFT => KeyCode::Left,
        VK_RIGHT => KeyCode::Right,
        VK_UP => KeyCode::Up,
        VK_DOWN => KeyCode::Down,
        VK_HOME => KeyCode::Home,
        VK_END => KeyCode::End,
        VK_PRIOR => KeyCode::PageUp,
        VK_NEXT => KeyCode::PageDown,
        VK_F1..=VK_F24 => KeyCode::F((key - VK_F1 + 1) as u8),
        // (these keys have the numbers of their letters in ASCII. With Alt, too, it is AltGr, which types letters)
        VK_0..=VK_9 | VK_A..=VK_Z if only_control => KeyCode::Char(char::from(key as u8).to_ascii_lowercase()),
        _ => return None,
    };
    Some(Press::Key(KeyEvent::new(code, held)))
}

/// Whether the key was down before: it is held, and this is not the first of it.
pub fn again(long: isize) -> bool {
    long & (1 << 30) != 0
}

/// The letter that `unit` of WM_CHAR ends, and the half of one that is to be kept until the next. `half`: the one kept before.
/// Control characters are no letters: their keys are told as keys.
pub fn letter(half: Option<u16>, unit: u16) -> (Option<char>, Option<u16>) {
    match unit {
        0xd800..0xdc00 => (None, Some(unit)),
        0xdc00..0xe000 => (half.and_then(|half| char::decode_utf16([half, unit]).next()?.ok()), None),
        _ => (char::from_u32(unit.into()).filter(|c| !c.is_control()), None),
    }
}

/// How many points the wheel turned, and what is left for the next time: a touchpad turns it in steps that may be less than a point.
pub fn turned(left: i32, by: i16) -> (i16, i32) {
    let all = left + i32::from(by) * NOTCH_POINTS;
    ((all / NOTCH) as i16, all % NOTCH)
}

/// The two numbers in one, as places come.
pub fn pair(long: isize) -> (i32, i32) {
    (i32::from(long as i16), i32::from((long >> 16) as i16))
}

/// The point that the middle of a pixel is in, on a screen with `dpi` pixels to an inch.
pub fn point(pixel: i32, dpi: u32) -> i16 {
    let point = ((2 * i64::from(pixel) + 1) * 96).div_euclid(2 * i64::from(dpi.clamp(48, 960)));
    point.clamp(i16::MIN.into(), i16::MAX.into()) as i16
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: KeyModifiers = KeyModifiers::NONE;
    const SHIFT: KeyModifiers = KeyModifiers::SHIFT;
    const ALT: KeyModifiers = KeyModifiers::ALT;
    const CONTROL: KeyModifiers = KeyModifiers::CONTROL;
    /// Of the arrows and so on that are not among the numbers.
    const APART: isize = 1 << 24;

    fn key(code: KeyCode, held: KeyModifiers) -> Option<Press> {
        Some(Press::Key(KeyEvent::new(code, held)))
    }

    #[test]
    fn keys_that_type_nothing_are_told_with_what_is_held() {
        for (number, code) in [
            (VK_RETURN, KeyCode::Enter),
            (VK_TAB, KeyCode::Tab),
            (VK_BACK, KeyCode::Backspace),
            (VK_DELETE, KeyCode::Delete),
            (VK_INSERT, KeyCode::Insert),
            (VK_ESCAPE, KeyCode::Esc),
            (VK_LEFT, KeyCode::Left),
            (VK_RIGHT, KeyCode::Right),
            (VK_UP, KeyCode::Up),
            (VK_DOWN, KeyCode::Down),
            (VK_HOME, KeyCode::Home),
            (VK_END, KeyCode::End),
            (VK_PRIOR, KeyCode::PageUp),
            (VK_NEXT, KeyCode::PageDown),
            (VK_F1, KeyCode::F(1)),
            (VK_F10, KeyCode::F(10)),
            (VK_F24, KeyCode::F(24)),
        ] {
            for held in [NONE, ALT, CONTROL, CONTROL | ALT] {
                assert_eq!(press(number, APART, held), key(code, held));
            }
        }
        assert_eq!(press(VK_TAB, 0, SHIFT), key(KeyCode::BackTab, SHIFT));
        assert_eq!(press(VK_TAB, 0, SHIFT | CONTROL), key(KeyCode::BackTab, SHIFT | CONTROL));
        assert_eq!(press(VK_HOME, APART, SHIFT), key(KeyCode::Home, SHIFT));
        for number in [VK_SHIFT, VK_CONTROL, VK_MENU, VK_CAPITAL, VK_LWIN, VK_PACKET, VK_PROCESSKEY, 0, u16::MAX] {
            assert_eq!(press(number, 0, NONE), None);
        }
    }

    #[test]
    fn letters_are_keys_only_with_control() {
        assert_eq!(press(VK_X, 0, CONTROL), key(KeyCode::Char('x'), CONTROL));
        assert_eq!(press(VK_X, 0, CONTROL | SHIFT), key(KeyCode::Char('x'), CONTROL | SHIFT));
        assert_eq!(press(VK_A, 0, CONTROL), key(KeyCode::Char('a'), CONTROL));
        assert_eq!(press(VK_Z, 0, CONTROL), key(KeyCode::Char('z'), CONTROL));
        assert_eq!(press(VK_0, 0, CONTROL), key(KeyCode::Char('0'), CONTROL));
        assert_eq!(press(VK_9, 0, CONTROL), key(KeyCode::Char('9'), CONTROL));
        for held in [NONE, SHIFT, ALT, CONTROL | ALT, CONTROL | ALT | SHIFT] {
            assert_eq!(press(VK_X, 0, held), None);
            assert_eq!(press(VK_V, 0, held), None);
        }
        assert_eq!(press(VK_SPACE, 0, ALT), None);
        assert_eq!(press(VK_OEM_COMMA, 0, CONTROL), None);
    }

    #[test]
    fn two_ways_to_paste() {
        assert_eq!(press(VK_V, 0, CONTROL), Some(Press::Paste));
        assert_eq!(press(VK_V, 0, CONTROL | SHIFT), Some(Press::Paste));
        assert_eq!(press(VK_INSERT, 0, SHIFT), Some(Press::Paste));
        assert_eq!(press(VK_INSERT, APART, SHIFT | CONTROL), key(KeyCode::Insert, SHIFT | CONTROL));
    }

    #[test]
    fn what_windows_does_with_alt_is_left_to_it() {
        assert_eq!(press(VK_F4, 0, ALT), None);
        assert_eq!(press(VK_F4, 0, NONE), key(KeyCode::F(4), NONE));
        // Part of a number, with Num Lock and without.
        for number in [VK_NUMPAD0, VK_NUMPAD9, VK_INSERT, VK_HOME, VK_UP, VK_NEXT, VK_CLEAR] {
            assert_eq!(press(number, 0, ALT), None);
        }
    }

    #[test]
    fn a_key_that_is_held() {
        assert!(again(1 << 30 | 1));
        assert!(!again(1) && !again(1 << 29 | 1 << 31));
    }

    #[test]
    fn letters_in_one_or_two_units() {
        let typed = |units: &[u16]| {
            let mut kept = None;
            let mut letters = String::new();
            for unit in units {
                let (letter, half) = letter(kept, *unit);
                letters.extend(letter);
                kept = half;
            }
            (letters, kept)
        };
        let units: Vec<u16> = "aŽ€中😀😁".encode_utf16().collect();
        assert_eq!(typed(&units), ("aŽ€中😀😁".into(), None));
        // Halves that do not belong together type nothing, and take nothing with them.
        assert_eq!(typed(&[0xde00, 0x61]), ("a".into(), None));
        assert_eq!(typed(&[0xd83d, 0x61, 0xde00]), ("a".into(), None));
        assert_eq!(typed(&[0xd83d, 0xd83d, 0xde00]), ("😀".into(), None));
        assert_eq!(typed(&[0xd83d]), (String::new(), Some(0xd83d)));
        // Control characters: Backspace, Tab, Enter, Ctrl-X, Esc, Ctrl-Backspace, and some more.
        assert_eq!(typed(&[8, 9, 13, 10, 0x18, 0x1b, 0x7f, 0x85, 0]), (String::new(), None));
    }

    #[test]
    fn small_steps_of_the_wheel_add_up() {
        assert_eq!(turned(0, 120), (60, 0));
        assert_eq!(turned(0, -240), (-120, 0));
        for (step, points) in [(1, 60), (-1, -60), (7, 420), (-7, -420)] {
            let (mut sum, mut left) = (0, 0);
            for _ in 0..120 {
                let (points, rest) = turned(left, step);
                sum += points;
                left = rest;
            }
            assert_eq!((sum, left), (points, 0));
        }
        assert_eq!(turned(turned(0, 1).1, -1), (0, 0), "there and back");
        assert_eq!(turned(119, i16::MAX).0, 16384);
        assert_eq!(turned(-119, i16::MIN).0, -16384);
    }

    #[test]
    fn pixels_to_points() {
        for pixel in [-300, -1, 0, 1, 959] {
            assert_eq!(point(pixel, 96), pixel as i16);
        }
        // 150 %: three pixels are two points, and the one in the middle is where most of it is.
        assert_eq!([-1, 0, 1, 2, 3, 4].map(|pixel| point(pixel, 144)), [-1, 0, 1, 1, 2, 3]);
        assert_eq!([-3, -2, -1, 0, 1, 2].map(|pixel| point(pixel, 192)), [-2, -1, -1, 0, 0, 1]);
        assert_eq!((point(i32::MAX, 96), point(i32::MIN, 96)), (i16::MAX, i16::MIN));
        assert_eq!(point(100, 0), 201, "no less than 48, as the painter takes it");
        assert_eq!(pair((-5i32 << 16 | 0xfffe) as isize), (-2, -5));
    }
}
