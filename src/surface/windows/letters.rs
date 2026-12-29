// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Letters that Chatty's own font lacks, from the fonts of Windows.

use std::ptr::null_mut;

use windows_sys::core::{w, PCWSTR};
use windows_sys::Win32::Foundation::SIZE;
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC, DeleteObject, GdiFlush, GetGlyphIndicesW, GetTextExtentPoint32W,
    SelectObject, SetBkMode, SetTextAlign, SetTextColor, TextOutW, ANTIALIASED_QUALITY, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    DEFAULT_CHARSET, DIB_RGB_COLORS, GGI_MARK_NONEXISTING_GLYPHS, HDC, HGDIOBJ, TA_BASELINE, TRANSPARENT,
};

use crate::surface::draw::{Letters, Mask};
use crate::surface::Weight;

/// Larger letters are not drawn.
const MOST: u32 = 1000;

/// The fonts of this computer.
#[derive(Default)]
pub struct System(Option<Canvas>);

impl Letters for System {
    fn letter(&mut self, c: char, weight: Weight, size: u32) -> Option<Mask> {
        if size == 0 || size > MOST {
            return None;
        }
        if self.0.is_none() {
            self.0 = Canvas::new();
        }
        self.0.as_ref()?.letter(c, weight, size as i32)
    }
}

/// Where GDI draws: white, from the baseline, on what is there.
struct Canvas(HDC);

impl Canvas {
    fn new() -> Option<Canvas> {
        // SAFETY: makes a new canvas in memory, and sets it up if there is one.
        unsafe {
            let canvas = CreateCompatibleDC(null_mut());
            if canvas.is_null() {
                return None;
            }
            SetTextColor(canvas, 0xff_ffff);
            SetBkMode(canvas, TRANSPARENT as i32);
            SetTextAlign(canvas, TA_BASELINE);
            Some(Canvas(canvas))
        }
    }

    fn letter(&self, c: char, weight: Weight, size: i32) -> Option<Mask> {
        let mut units = [0; 2];
        let units = &*c.encode_utf16(&mut units);
        let (name, weight) = match weight {
            _ if self.is_emoji(c, units) => (w!("Segoe UI Emoji"), 400), // it has no bold one
            Weight::Regular => (w!("Segoe UI"), 400),
            Weight::Bold => (w!("Segoe UI"), 600),
        };
        let mut height = size;
        let mut font = self.font(name, weight, height)?;
        let mut wide = self.width(units)?;
        while wide > size && height > 1 {
            height = (height * size / wide).clamp(1, height - 1);
            drop(font); // before the next is chosen: it puts back what was there before
            font = self.font(name, weight, height)?;
            wide = self.width(units)?;
        }
        let picture = Picture::new(self, size, 3 * size)?;
        // SAFETY: the font and the picture are chosen, and `units` outlives the call.
        if unsafe { TextOutW(self.0, (size - wide).max(0) / 2, 2 * size, units.as_ptr(), units.len() as i32) } == 0 {
            return None;
        }
        let cover = picture.cover();
        drop(font);
        cover.iter().any(|&cover| cover > 0).then_some(Mask { left: 0, top: -2 * size, width: size as usize, cover })
    }

    /// Whether `c` is for the font of emoji: all of the newer ones, and those older signs that it has.
    fn is_emoji(&self, c: char, units: &[u16]) -> bool {
        match c {
            '\u{1f000}'..='\u{1faff}' => true,
            '\u{2190}'..='\u{2bff}' => self.font(w!("Segoe UI Emoji"), 400, 16).is_some_and(|_font| {
                let mut glyph = u16::MAX;
                // SAFETY: the font is chosen; one character is read and one number written.
                unsafe { GetGlyphIndicesW(self.0, units.as_ptr(), 1, &mut glyph, GGI_MARK_NONEXISTING_GLYPHS) };
                glyph != u16::MAX
            }),
            _ => false,
        }
    }

    /// Choose the font `name`, `height` pixels high as fonts count it, like the size of Chatty's own.
    fn font(&self, name: PCWSTR, weight: i32, height: i32) -> Option<Chosen<'_>> {
        let (charset, quality) = (DEFAULT_CHARSET.into(), ANTIALIASED_QUALITY.into());
        // SAFETY: the name is NUL-terminated and static; the rest are numbers.
        let font = unsafe { CreateFontW(-height, 0, 0, 0, weight, 0, 0, 0, charset, 0, 0, quality, 0, name) };
        self.choose(font)
    }

    /// How far a letter in the chosen font would move the next one on.
    fn width(&self, units: &[u16]) -> Option<i32> {
        let mut size = SIZE::default();
        // SAFETY: `units` and `size` outlive the call.
        let done = unsafe { GetTextExtentPoint32W(self.0, units.as_ptr(), units.len() as i32, &mut size) };
        (done != 0).then_some(size.cx)
    }

    /// Draw with `object` from now on, which is new, or null if it could not be made.
    fn choose(&self, object: HGDIOBJ) -> Option<Chosen<'_>> {
        if object.is_null() {
            return None;
        }
        // SAFETY: both are ours; if it can't be chosen, it is freed here and used no more.
        unsafe {
            let before = SelectObject(self.0, object);
            if before.is_null() {
                DeleteObject(object);
                return None;
            }
            Some(Chosen { canvas: self, object, before })
        }
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        // SAFETY: made in `new`, and freed once.
        unsafe { DeleteDC(self.0) };
    }
}

/// A font or a picture that the canvas uses until this is dropped; then it is freed.
struct Chosen<'a> {
    canvas: &'a Canvas,
    object: HGDIOBJ,
    before: HGDIOBJ,
}

impl Drop for Chosen<'_> {
    fn drop(&mut self) {
        // SAFETY: the canvas gets back what it had, so the object is in no use when it is freed.
        unsafe {
            SelectObject(self.canvas.0, self.before);
            DeleteObject(self.object);
        }
    }
}

/// What the canvas draws on, black at first. It is wiped before it is freed: it shows what you write.
struct Picture<'a> {
    pixels: *mut u32,
    count: usize,
    _chosen: Chosen<'a>,
}

impl<'a> Picture<'a> {
    fn new(canvas: &'a Canvas, width: i32, height: i32) -> Option<Picture<'a>> {
        let mut pixels = null_mut();
        // SAFETY: the header says all there is to say about 32-bit pixels, and may otherwise be zero. The place for the
        // pixels may be written.
        let bitmap = unsafe {
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader = BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                biHeight: -height, // from the top
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..std::mem::zeroed()
            };
            CreateDIBSection(canvas.0, &info, DIB_RGB_COLORS, &mut pixels, null_mut(), 0)
        };
        let chosen = canvas.choose(bitmap)?;
        (!pixels.is_null()).then(|| Picture { pixels: pixels.cast(), count: (width * height) as usize, _chosen: chosen })
    }

    /// How white each pixel is.
    fn cover(&self) -> Vec<u8> {
        // SAFETY: GDI is done with the pixels after GdiFlush. They are there as long as the picture, `count` of them.
        let pixels = unsafe {
            GdiFlush();
            std::slice::from_raw_parts(self.pixels, self.count)
        };
        pixels.iter().map(|pixel| (pixel >> 8) as u8).collect()
    }
}

impl Drop for Picture<'_> {
    fn drop(&mut self) {
        // SAFETY: GDI is done with the pixels after GdiFlush; they are freed only after this, with the picture.
        unsafe {
            GdiFlush();
            crate::alloc::wipe(self.pixels.cast(), self.count * size_of::<u32>());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first and last column and row with something in them.
    fn ink(mask: &Mask) -> [usize; 4] {
        let at: Vec<_> = (0..mask.cover.len()).filter(|&i| mask.cover[i] > 0).map(|i| (i % mask.width, i / mask.width)).collect();
        let (columns, rows) = (at.iter().map(|at| at.0), at.iter().map(|at| at.1));
        [columns.clone().min().unwrap(), columns.max().unwrap(), rows.clone().min().unwrap(), rows.max().unwrap()]
    }

    #[test]
    fn a_letter_stands_on_the_baseline_in_the_middle_of_its_space() {
        let mut system = System::default();
        for size in [12, 15, 20, 23, 30, 60] {
            for (c, weight) in [('A', Weight::Regular), ('б', Weight::Regular), ('A', Weight::Bold)] {
                let mask = system.letter(c, weight, size).unwrap();
                let size = size as usize;
                assert_eq!((mask.left, mask.top, mask.width, mask.cover.len()), (0, -2 * size as i32, size, 3 * size * size));
                let [left, right, top, bottom] = ink(&mask);
                assert!(left.abs_diff(size - 1 - right) <= 2 + size / 8, "{c} at {size}: {left} to {right}");
                assert!((2 * size - 2..=2 * size).contains(&bottom), "{c} at {size} ends at {bottom}");
                assert!((size / 2..=size).contains(&(bottom + 1 - top)), "{c} at {size} is from {top} to {bottom}");
            }
        }
    }

    #[test]
    fn whatever_the_fonts_have_keeps_to_its_place() {
        let mut system = System::default();
        for c in ['漢', 'か', '한', 'ש', 'ก', 'W', 'Ǆ', '⌚', '→', '😀', '𠀀', '\u{10ffff}'] {
            for size in [1, 2, 15, 40] {
                if let Some(mask) = system.letter(c, Weight::Bold, size) {
                    assert_eq!((mask.left, mask.top, mask.width), (0, -2 * size as i32, size as usize));
                    assert_eq!(mask.cover.len(), 3 * (size * size) as usize);
                }
            }
        }
    }

    #[test]
    fn a_letter_wider_than_its_space_is_made_smaller() {
        let canvas = Canvas::new().unwrap();
        let _font = canvas.font(w!("Segoe UI"), 400, 40).unwrap();
        let units: Vec<u16> = "Ǆ".encode_utf16().collect();
        let wide = canvas.width(&units).unwrap();
        let [left, right, ..] = ink(&canvas.letter('Ǆ', Weight::Regular, 40).unwrap());
        assert!(right - left < 40 && (wide <= 40 || right - left > 25), "{left} to {right}, of {wide}");
    }

    #[test]
    fn nothing_comes_of_a_space_or_an_absurd_size() {
        let mut system = System::default();
        assert_eq!(system.letter(' ', Weight::Regular, 20), None);
        for size in [0, MOST + 1, u32::MAX] {
            assert_eq!(system.letter('A', Weight::Regular, size), None);
        }
        assert!(system.letter('A', Weight::Regular, MOST).is_some());
    }

    /// A program can have 10000 fonts and pictures at once. (Whether one is still there Windows doesn't say for certain.)
    #[test]
    fn no_font_or_picture_is_left_behind() {
        let mut system = System::default();
        for n in 0..10_500 {
            assert!(system.letter('A', Weight::Regular, 12).is_some(), "{n}");
        }
        for n in 0..10_500 {
            assert!(Canvas::new().is_some(), "{n}");
        }
    }
}
