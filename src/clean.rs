// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Photos without what they say about you.
//!
//! A photo's file holds more than the picture: where and when it was taken,
//! with which camera, by whom, a small copy from before it was cropped.
//! [`clean`] writes the file anew with only the parts that make up the
//! picture. It works from a list of what may stay, not of what must go, so a
//! kind of metadata nobody thought of is dropped too. The picture itself is
//! copied as it is, without loss.
//!
//! One thing is kept from the metadata: which way up the picture is (a number
//! from 1 to 8), in a new, otherwise empty Exif block. Colour profiles are
//! dropped, since they can name the camera or the screen: the colours of some
//! photos look a little duller.
//!
//! What the picture shows stays, of course, and so do traces in the picture
//! itself: the noise of a camera's sensor, how strongly it compresses, and
//! marks hidden in the picture or in its compressed data.

use std::fmt;

/// The kinds of files that can be cleaned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Jpeg,
    Png,
    WebP,
}

impl Kind {
    /// What a file is, by its first bytes: its name may say anything.
    pub fn of(data: &[u8]) -> Option<Kind> {
        if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
            Some(Kind::Jpeg)
        } else if data.starts_with(PNG_SIGNATURE) {
            Some(Kind::Png)
        } else if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP") {
            Some(Kind::WebP)
        } else {
            None
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Kind::Jpeg => "jpg",
            Kind::Png => "png",
            Kind::WebP => "webp",
        }
    }
}

/// Bytes of a file that [`Kind::of`] needs.
pub const KIND_BYTES: usize = 12;

/// The photo is damaged, or made in a way this module does not know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unreadable;

impl fmt::Display for Unreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the photo is damaged, or of an unusual kind")
    }
}

impl std::error::Error for Unreadable {}

type Result<T> = std::result::Result<T, Unreadable>;

/// The photo `data`, of the given kind, with nothing but the picture in it.
pub fn clean(kind: Kind, data: &[u8]) -> Result<Vec<u8>> {
    match kind {
        Kind::Jpeg => jpeg(data),
        Kind::Png => png(data),
        Kind::WebP => webp(data),
    }
}

/// Reads a file from start to end, never past it.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count).ok_or(Unreadable)?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Unreadable)
    }

    fn expect(&mut self, bytes: &[u8]) -> Result<()> {
        ensure(self.take(bytes.len())? == bytes)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<usize> {
        Ok(u16::from_be_bytes(self.array()?).into())
    }
}

fn ensure(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Unreadable)
}

// --- which way up ------------------------------------------------------------------------

/// The tag of the orientation in Exif (which has the form of a TIFF file).
const ORIENTATION: u16 = 0x0112;
const EXIF_HEADER: &[u8] = b"Exif\0\0";

/// Which way up the picture is, if this Exif block says it: 1 is upright.
/// A damaged block counts as none: nothing else of it is used.
fn orientation(exif: &[u8]) -> Option<u8> {
    let tiff = exif.strip_prefix(EXIF_HEADER).unwrap_or(exif);
    let little = match tiff.get(..4)? {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return None,
    };
    let u16_at = |at: usize| {
        let bytes = tiff.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if little { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
    };
    let u32_at = |at: usize| {
        let bytes = tiff.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if little { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
    };
    let directory = usize::try_from(u32_at(4)?).ok()?;
    let entries = usize::from(u16_at(directory)?);
    let entry = (0..entries).map_while(|n| directory.checked_add(2 + 12 * n)).find(|at| u16_at(*at) == Some(ORIENTATION))?;
    if u32_at(entry + 4)? != 1 {
        return None;
    }
    // A number of 16 bits; some programs write 8 or 32.
    let turned = match u16_at(entry + 2)? {
        1 => u32::from(*tiff.get(entry + 8)?),
        3 => u32::from(u16_at(entry + 8)?),
        4 => u32_at(entry + 8)?,
        _ => return None,
    };
    u8::try_from(turned).ok().filter(|turned| (1..=8).contains(turned))
}

/// The first Exif block that says it decides; a picture that is upright needs none.
fn to_turn(turned: Option<u8>) -> Option<u8> {
    turned.filter(|turned| *turned != 1)
}

/// An Exif block that says which way up the picture is, and nothing else.
fn exif_with(orientation: u8) -> Vec<u8> {
    let mut tiff = b"MM\0*\0\0\0\x08\0\x01".to_vec(); // one entry, at byte 8
    tiff.extend_from_slice(&ORIENTATION.to_be_bytes());
    tiff.extend_from_slice(&[0, 3, 0, 0, 0, 1, 0, orientation, 0, 0]);
    tiff.extend_from_slice(&[0; 4]); // no directory after this one
    tiff
}

// --- JPEG --------------------------------------------------------------------------------

/// A segment of a JPEG file: its marker, its length and its data.
fn segment(out: &mut Vec<u8>, marker: u8, data: &[&[u8]]) -> Result<()> {
    let length = 2 + data.iter().map(|d| d.len()).sum::<usize>();
    out.extend_from_slice(&[0xFF, marker]);
    out.extend_from_slice(&u16::try_from(length).map_err(|_| Unreadable)?.to_be_bytes());
    data.iter().for_each(|d| out.extend_from_slice(d));
    Ok(())
}

fn jpeg(data: &[u8]) -> Result<Vec<u8>> {
    let mut input = Bytes(data);
    input.expect(&[0xFF, 0xD8])?;
    let (mut jfif, mut turned, mut adobe) = (false, None, None);
    let (mut frame, mut scans) = (false, false);
    let mut picture = Vec::with_capacity(data.len());
    loop {
        input.expect(&[0xFF])?;
        let mut marker = input.u8()?;
        while marker == 0xFF {
            marker = input.u8()?; // any number of FF may come before a marker
        }
        if marker == 0xD9 {
            break; // the end: whatever follows (a video, a larger copy) is not the picture
        }
        // The other markers without a length have no place here.
        ensure(marker >= 0xC0 && !(0xD0..=0xD8).contains(&marker))?;
        let length = input.u16()?.checked_sub(2).ok_or(Unreadable)?;
        let content = input.take(length)?;
        match marker {
            0xE0 if content.starts_with(b"JFIF\0") && content.len() >= 14 => jfif = true,
            0xE1 if content.starts_with(EXIF_HEADER) => turned = turned.or(orientation(content)),
            // How the colours are stored: without it, some pictures come out in the wrong ones.
            0xEE if content.starts_with(b"Adobe") => adobe = content.get(11).copied().filter(|transform| *transform <= 2).or(adobe),
            0xE0..=0xEF | 0xFE => {} // everything else that programs add, and comments
            0xDB => {
                check_quantization(content)?;
                segment(&mut picture, marker, &[content])?;
            }
            0xC4 => {
                check_huffman(content)?;
                segment(&mut picture, marker, &[content])?;
            }
            0xDD => {
                ensure(content.len() == 2)?;
                segment(&mut picture, marker, &[content])?;
            }
            // The usual kinds: baseline, extended and progressive.
            0xC0..=0xC2 => {
                let components = usize::from(*content.get(5).ok_or(Unreadable)?);
                ensure(!frame && (1..=4).contains(&components) && content.len() == 6 + 3 * components)?;
                frame = true;
                segment(&mut picture, marker, &[content])?;
            }
            0xDA => {
                let components = usize::from(*content.first().ok_or(Unreadable)?);
                ensure(frame && (1..=4).contains(&components) && content.len() == 4 + 2 * components)?;
                scans = true;
                segment(&mut picture, marker, &[content])?;
                let scan = input.take(scan_length(input.0)?)?;
                picture.extend_from_slice(scan);
            }
            _ => return Err(Unreadable),
        }
    }
    ensure(scans)?;
    let mut out = Vec::with_capacity(picture.len() + 100);
    out.extend_from_slice(&[0xFF, 0xD8]);
    if jfif {
        // Version 1.1, no resolution, no small copy of the picture.
        segment(&mut out, 0xE0, &[b"JFIF\0", &[1, 1, 0, 0, 1, 0, 1, 0, 0]])?;
    }
    if let Some(turned) = to_turn(turned) {
        segment(&mut out, 0xE1, &[EXIF_HEADER, &exif_with(turned)])?;
    }
    if let Some(transform) = adobe {
        segment(&mut out, 0xEE, &[b"Adobe", &[0, 100, 0, 0, 0, 0, transform]])?;
    }
    out.append(&mut picture);
    out.extend_from_slice(&[0xFF, 0xD9]);
    Ok(out)
}

/// The length of a scan's data: up to the next marker, except those that belong to it.
fn scan_length(data: &[u8]) -> Result<usize> {
    let mut at = 0;
    loop {
        at += data.get(at..).and_then(|rest| rest.iter().position(|b| *b == 0xFF)).ok_or(Unreadable)?;
        match data.get(at + 1).ok_or(Unreadable)? {
            0x00 | 0xD0..=0xD7 => at += 2, // an FF in the data, or a restart
            0xFF => at += 1,               // any number of FF may come before a marker
            _ => return Ok(at),
        }
    }
}

/// Only tables, and nothing after them.
fn check_quantization(content: &[u8]) -> Result<()> {
    let mut tables = Bytes(content);
    while !tables.0.is_empty() {
        let kind = tables.u8()?;
        ensure(kind >> 4 <= 1 && kind & 0xF <= 3)?;
        tables.take(64 << (kind >> 4))?;
    }
    Ok(())
}

fn check_huffman(content: &[u8]) -> Result<()> {
    let mut tables = Bytes(content);
    while !tables.0.is_empty() {
        let kind = tables.u8()?;
        ensure(kind >> 4 <= 1 && kind & 0xF <= 3)?;
        let codes: usize = tables.take(16)?.iter().map(|count| usize::from(*count)).sum();
        ensure(codes <= 256)?;
        tables.take(codes)?;
    }
    Ok(())
}

// --- PNG ---------------------------------------------------------------------------------

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

fn png(data: &[u8]) -> Result<Vec<u8>> {
    let mut input = Bytes(data);
    input.expect(PNG_SIGNATURE)?;
    let mut header = PNG_SIGNATURE.to_vec();
    let mut picture = Vec::with_capacity(data.len());
    let (mut turned, mut animated, mut pixels) = (None, false, false);
    let mut colours = 0; // how the picture stores them
    loop {
        let before = input.0;
        let length = usize::try_from(u32::from_be_bytes(input.array()?)).map_err(|_| Unreadable)?;
        let name: [u8; 4] = input.array()?;
        let content = input.take(length)?;
        let checksum = u32::from_be_bytes(input.array()?);
        let first = header.len() == PNG_SIGNATURE.len();
        ensure(first == (&name == b"IHDR"))?;
        let keep = match &name {
            b"IHDR" => {
                ensure(length == 13)?;
                colours = content[9];
                true
            }
            b"PLTE" => {
                ensure(length <= 768 && length.is_multiple_of(3))?;
                colours == 3 // for the others it is only a hint
            }
            b"tRNS" => match colours {
                0 => length == 2,
                2 => length == 6,
                3 => length <= 256,
                _ => false, // it means nothing there
            },
            b"IDAT" => {
                pixels = true;
                true
            }
            b"IEND" => {
                ensure(length == 0)?;
                true
            }
            // Which of the standard ways the colours are meant. (Measured
            // ones, gAMA and cHRM, can be those of your own screen.)
            b"sRGB" => length == 1,
            b"cICP" => length == 4,
            // Moving pictures.
            b"acTL" => {
                animated = length == 8 && !pixels;
                animated
            }
            b"fcTL" => animated && length == 26,
            b"fdAT" => animated,
            b"eXIf" => {
                turned = turned.or(orientation(content));
                false
            }
            // An unknown part starting with a capital letter is needed to show the picture.
            _ => {
                ensure(name[0].is_ascii_lowercase())?;
                false
            }
        };
        if keep {
            ensure(crc32(&[&name, content]) == checksum)?;
            let whole = &before[..before.len() - input.0.len()];
            if first { &mut header } else { &mut picture }.extend_from_slice(whole);
        }
        if &name == b"IEND" {
            break; // what follows is not the picture (it can be what was cropped away)
        }
    }
    ensure(pixels)?;
    if let Some(turned) = to_turn(turned) {
        let exif = exif_with(turned);
        header.extend_from_slice(&(exif.len() as u32).to_be_bytes());
        header.extend_from_slice(b"eXIf");
        header.extend_from_slice(&exif);
        header.extend_from_slice(&crc32(&[b"eXIf", &exif]).to_be_bytes());
    }
    header.append(&mut picture);
    Ok(header)
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 == 1 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            bit += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
};

/// The checksum of PNG's chunks (only against damage; nothing secret depends on it).
fn crc32(parts: &[&[u8]]) -> u32 {
    let bytes = parts.iter().copied().flatten();
    !bytes.fold(!0, |c, byte| CRC_TABLE[usize::from(c as u8 ^ byte)] ^ (c >> 8))
}

// --- WebP -------------------------------------------------------------------------------

/// The flags of a WebP file that are about the picture: it has transparency, it moves.
const WEBP_ALPHA: u8 = 0x10;
const WEBP_ANIMATED: u8 = 0x02;
const WEBP_EXIF: u8 = 0x08;

/// The next part of a WebP file: its name and its content.
fn webp_chunk<'a>(input: &mut Bytes<'a>) -> Result<([u8; 4], &'a [u8])> {
    let name = input.array()?;
    let length = usize::try_from(u32::from_le_bytes(input.array()?)).map_err(|_| Unreadable)?;
    let content = input.take(length)?;
    if length % 2 == 1 && !input.0.is_empty() {
        input.take(1)?; // each part starts at an even place
    }
    Ok((name, content))
}

fn put_webp_chunk(out: &mut Vec<u8>, name: &[u8; 4], content: &[u8]) -> Result<()> {
    out.extend_from_slice(name);
    out.extend_from_slice(&u32::try_from(content.len()).map_err(|_| Unreadable)?.to_le_bytes());
    out.extend_from_slice(content);
    if content.len() % 2 == 1 {
        out.push(0);
    }
    Ok(())
}

fn webp(data: &[u8]) -> Result<Vec<u8>> {
    let mut input = Bytes(data);
    input.expect(b"RIFF")?;
    let length = usize::try_from(u32::from_le_bytes(input.array()?)).map_err(|_| Unreadable)?;
    let mut input = Bytes(input.take(length)?); // what follows is not the picture
    input.expect(b"WEBP")?;
    let mut out = b"RIFF\0\0\0\0WEBP".to_vec();
    out.reserve(data.len());
    let (name, content) = webp_chunk(&mut input)?;
    match &name {
        b"VP8 " | b"VP8L" => put_webp_chunk(&mut out, &name, content)?, // only a picture
        b"VP8X" => {
            let mut header: [u8; 10] = content.try_into().map_err(|_| Unreadable)?;
            let (mut parts, mut pixels, mut frames, mut turned) = (Vec::with_capacity(data.len()), false, false, None);
            while !input.0.is_empty() {
                let (name, content) = webp_chunk(&mut input)?;
                match &name {
                    b"VP8 " | b"VP8L" | b"ALPH" => {
                        ensure(!pixels)?; // one picture, its transparency before it
                        pixels = &name != b"ALPH";
                        put_webp_chunk(&mut parts, &name, content)?;
                    }
                    b"ANIM" => {
                        ensure(content.len() == 6)?;
                        put_webp_chunk(&mut parts, &name, content)?;
                    }
                    b"ANMF" => {
                        ensure(header[0] & WEBP_ANIMATED != 0)?;
                        frames = true;
                        put_webp_chunk(&mut parts, &name, &webp_frame(content)?)?;
                    }
                    b"EXIF" => turned = turned.or(orientation(content)),
                    _ => {}
                }
            }
            ensure(pixels != frames)?;
            let turned = to_turn(turned);
            header[0] = header[0] & (WEBP_ALPHA | WEBP_ANIMATED) | if turned.is_some() { WEBP_EXIF } else { 0 };
            header[1..4].fill(0); // reserved
            put_webp_chunk(&mut out, b"VP8X", &header)?;
            out.append(&mut parts);
            if let Some(turned) = turned {
                put_webp_chunk(&mut out, b"EXIF", &exif_with(turned))?;
            }
        }
        _ => return Err(Unreadable),
    }
    let length = u32::try_from(out.len() - 8).map_err(|_| Unreadable)?;
    out[4..8].copy_from_slice(&length.to_le_bytes());
    Ok(out)
}

/// One picture of a moving one: where it goes, then its own parts.
fn webp_frame(content: &[u8]) -> Result<Vec<u8>> {
    let mut input = Bytes(content);
    let mut out = input.take(16)?.to_vec();
    let mut pixels = false;
    while !input.0.is_empty() {
        let (name, content) = webp_chunk(&mut input)?;
        if [b"VP8 ", b"VP8L", b"ALPH"].contains(&&name) {
            ensure(!pixels)?;
            pixels = &name != b"ALPH";
            put_webp_chunk(&mut out, &name, content)?;
        }
    }
    ensure(pixels)?;
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const SECRET: &[u8] = b"54.6872N 25.2797E, camera 12345";

    fn holds(data: &[u8], what: &[u8]) -> bool {
        data.windows(what.len()).any(|w| w == what)
    }

    /// Exif as a camera writes it: its model, the orientation, and where the place is.
    fn camera_exif(little: bool, turned: u16) -> Vec<u8> {
        let two = |v: u16| if little { v.to_le_bytes() } else { v.to_be_bytes() };
        let four = |v: u32| if little { v.to_le_bytes() } else { v.to_be_bytes() };
        let mut exif = EXIF_HEADER.to_vec();
        exif.extend_from_slice(if little { b"II*\0" } else { b"MM\0*" });
        exif.extend_from_slice(&four(8));
        exif.extend_from_slice(&two(3));
        for (tag, kind, count, value) in
            [(0x0110, 2, SECRET.len() as u32, four(50)), (ORIENTATION, 3, 1, [two(turned), [0; 2]].concat().try_into().unwrap())]
        {
            exif.extend_from_slice(&[two(tag), two(kind)].concat());
            exif.extend_from_slice(&four(count));
            exif.extend_from_slice(&value);
        }
        exif.extend_from_slice(&[two(0x8825), two(4)].concat());
        exif.extend_from_slice(&[four(1), four(50), four(0)].concat());
        exif.extend_from_slice(SECRET);
        exif
    }

    /// A photo with everything in it that a phone adds. (Its picture is not one that shows anything.)
    pub fn jpeg_photo(turned: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        segment(&mut out, 0xE0, &[b"JFIF\0", &[1, 2, 1, 1, 44, 1, 44, 1, 1], b"RGB"]).unwrap();
        segment(&mut out, 0xE1, &[&camera_exif(true, turned)]).unwrap();
        segment(&mut out, 0xE1, &[b"http://ns.adobe.com/xap/1.0/\0", SECRET]).unwrap();
        segment(&mut out, 0xE2, &[b"ICC_PROFILE\0\x01\x01", SECRET]).unwrap();
        segment(&mut out, 0xED, &[b"Photoshop 3.0\0", SECRET]).unwrap();
        segment(&mut out, 0xFE, &[SECRET]).unwrap();
        out.push(0xFF); // allowed before a marker
        segment(&mut out, 0xDB, &[&[0], &[1; 64]]).unwrap();
        segment(&mut out, 0xC2, &[&[8, 0, 8, 0, 8, 1, 1, 0x11, 0]]).unwrap();
        segment(&mut out, 0xC4, &[&[0, 1], &[0; 15], &[7]]).unwrap();
        for _ in 0..2 {
            segment(&mut out, 0xDA, &[&[1, 1, 0, 0, 63, 0]]).unwrap();
            out.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56]);
            segment(&mut out, 0xFE, &[SECRET]).unwrap();
        }
        out.extend_from_slice(&[0xFF, 0xD9]);
        out.extend_from_slice(b"\0\0\0\x18ftypmp42"); // the video of a "live" photo
        out.extend_from_slice(SECRET);
        out
    }

    fn png_chunk(out: &mut Vec<u8>, name: &[u8; 4], content: &[u8]) {
        out.extend_from_slice(&(content.len() as u32).to_be_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(content);
        out.extend_from_slice(&crc32(&[name, content]).to_be_bytes());
    }

    pub fn png_photo(turned: u16) -> Vec<u8> {
        let mut out = PNG_SIGNATURE.to_vec();
        png_chunk(&mut out, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]);
        for name in [b"tEXt", b"zTXt", b"iTXt", b"iCCP", b"tIME", b"pHYs", b"gAMA", b"cHRM", b"iDOT", b"sBIT", b"prVt"] {
            png_chunk(&mut out, name, SECRET);
        }
        png_chunk(&mut out, b"eXIf", &camera_exif(false, turned)[EXIF_HEADER.len()..]);
        png_chunk(&mut out, b"sRGB", &[0]);
        // One black pixel.
        png_chunk(&mut out, b"IDAT", &[0x78, 0x9C, 0x63, 0x60, 0, 0, 0, 2, 0, 1]);
        png_chunk(&mut out, b"tEXt", SECRET);
        png_chunk(&mut out, b"IEND", &[]);
        out.extend_from_slice(SECRET); // what an older, larger version of the file left behind
        out
    }

    pub fn webp_photo(turned: u16) -> Vec<u8> {
        let mut out = b"RIFF\0\0\0\0WEBP".to_vec();
        put_webp_chunk(&mut out, b"VP8X", &[0x3E, 0x99, 0x99, 0x99, 0, 0, 0, 0, 0, 0]).unwrap();
        put_webp_chunk(&mut out, b"ICCP", SECRET).unwrap();
        put_webp_chunk(&mut out, b"ANIM", &[0; 6]).unwrap();
        let mut frame = vec![0; 16];
        put_webp_chunk(&mut frame, b"ALPH", &[1, 2, 3]).unwrap();
        put_webp_chunk(&mut frame, b"VP8 ", &[4, 5, 6]).unwrap();
        put_webp_chunk(&mut frame, b"note", SECRET).unwrap();
        put_webp_chunk(&mut out, b"ANMF", &frame).unwrap();
        put_webp_chunk(&mut out, b"EXIF", &camera_exif(true, turned)).unwrap();
        put_webp_chunk(&mut out, b"XMP ", SECRET).unwrap();
        put_webp_chunk(&mut out, b"????", SECRET).unwrap();
        let length = out.len() as u32 - 8;
        out[4..8].copy_from_slice(&length.to_le_bytes());
        out.extend_from_slice(SECRET);
        out
    }

    fn cleaned(data: &[u8]) -> Vec<u8> {
        clean(Kind::of(data).unwrap(), data).unwrap()
    }

    #[test]
    fn photos_keep_the_picture_and_which_way_up_it_is_and_nothing_else() {
        for (photo, exif_at) in
            [(jpeg_photo as fn(u16) -> Vec<u8>, b"Exif\0\0MM"), (png_photo, b"eXIfMM\0*"), (webp_photo, b"\x1a\0\0\0MM\0*")]
        {
            let (kind, turned) = (Kind::of(&photo(6)).unwrap(), cleaned(&photo(6)));
            assert!(holds(&photo(6), SECRET) && !holds(&turned, SECRET), "{kind:?}");
            assert!(holds(&turned, exif_at), "{kind:?}");
            let at = turned.windows(4).position(|w| w == b"MM\0*").unwrap();
            assert_eq!(orientation(&turned[at..]), Some(6), "{kind:?}");
            assert_eq!(Kind::of(&turned), Some(kind));
            assert_eq!(cleaned(&turned), turned, "{kind:?}: clean already");
            // Upright, or not a direction at all: no Exif.
            for upright in [0, 1, 9, 600] {
                let upright = cleaned(&photo(upright));
                assert!(!holds(&upright, b"MM\0*") && upright.len() < turned.len(), "{kind:?}");
            }
        }
    }

    #[test]
    fn a_clean_jpeg_byte_for_byte() {
        let mut expected = vec![0xFF, 0xD8];
        segment(&mut expected, 0xE0, &[b"JFIF\0", &[1, 1, 0, 0, 1, 0, 1, 0, 0]]).unwrap();
        segment(&mut expected, 0xDB, &[&[0], &[1; 64]]).unwrap();
        segment(&mut expected, 0xC2, &[&[8, 0, 8, 0, 8, 1, 1, 0x11, 0]]).unwrap();
        segment(&mut expected, 0xC4, &[&[0, 1], &[0; 15], &[7]]).unwrap();
        for _ in 0..2 {
            segment(&mut expected, 0xDA, &[&[1, 1, 0, 0, 63, 0]]).unwrap();
            expected.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56]);
        }
        expected.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(cleaned(&jpeg_photo(1)), expected);
    }

    #[test]
    fn how_a_jpeg_stores_its_colours_is_kept() {
        let mut photo = vec![0xFF, 0xD8];
        segment(&mut photo, 0xEE, &[b"Adobe", &[0, 101, 0xAB, 0xCD, 0xAB, 0xCD, 2]]).unwrap();
        photo.extend_from_slice(&jpeg_photo(1)[2..]);
        let mut kept = Vec::new();
        segment(&mut kept, 0xEE, &[b"Adobe", &[0, 100, 0, 0, 0, 0, 2]]).unwrap();
        assert!(holds(&cleaned(&photo), &kept));
    }

    #[test]
    fn the_first_exif_block_that_says_it_decides_which_way_up() {
        let (upright, turned) = (camera_exif(true, 1), camera_exif(true, 6));
        let mut photo = vec![0xFF, 0xD8];
        segment(&mut photo, 0xE1, &[&upright]).unwrap();
        photo.extend_from_slice(&jpeg_photo(6)[2..]);
        assert!(!holds(&cleaned(&photo), EXIF_HEADER));
        // Written with 8 or 32 bits, as some programs do.
        let entry = turned.windows(4).position(|w| w == [0x12, 1, 3, 0]).unwrap();
        for kind in [1, 4] {
            let mut odd = turned.clone();
            odd[entry + 2] = kind;
            assert_eq!(orientation(&odd), Some(6));
        }
    }

    #[test]
    fn unusual_but_valid_jpegs_are_cleaned() {
        let mut photo = vec![0xFF, 0xD8];
        segment(&mut photo, 0xEE, &[b"Adobe\0"]).unwrap(); // too short to say anything
        photo.extend_from_slice(&jpeg_photo(1)[2..]);
        let at = photo.windows(2).position(|w| w == [0xFF, 0xD0]).unwrap();
        photo.insert(at, 0xFF); // before a restart
        assert!(holds(&cleaned(&photo), &[0x34, 0xFF, 0xFF, 0xD0, 0x56]) && !holds(&cleaned(&photo), b"Adobe"));
    }

    #[test]
    fn parts_that_mean_nothing_are_not_sent() {
        let mut png = PNG_SIGNATURE.to_vec();
        png_chunk(&mut png, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]);
        png_chunk(&mut png, b"PLTE", &SECRET[..30]);
        png_chunk(&mut png, b"tRNS", SECRET);
        png_chunk(&mut png, b"IDAT", &[1, 2, 3]);
        png_chunk(&mut png, b"IEND", &[]);
        assert!(!holds(&cleaned(&png), &SECRET[..30]));
        // A second picture in a WebP that shows one.
        let mut webp = b"RIFF\0\0\0\0WEBP".to_vec();
        put_webp_chunk(&mut webp, b"VP8X", &[0; 10]).unwrap();
        put_webp_chunk(&mut webp, b"VP8 ", &[1, 2]).unwrap();
        put_webp_chunk(&mut webp, b"VP8 ", SECRET).unwrap();
        let length = webp.len() as u32 - 8;
        webp[4..8].copy_from_slice(&length.to_le_bytes());
        assert_eq!(clean(Kind::WebP, &webp), Err(Unreadable));
    }

    #[test]
    fn a_moving_png_keeps_moving() {
        let mut photo = PNG_SIGNATURE.to_vec();
        png_chunk(&mut photo, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]);
        png_chunk(&mut photo, b"acTL", &[0; 8]);
        png_chunk(&mut photo, b"fcTL", &[0; 26]);
        png_chunk(&mut photo, b"IDAT", &[1, 2, 3]);
        png_chunk(&mut photo, b"fcTL", &[0; 26]);
        png_chunk(&mut photo, b"fdAT", &[0, 0, 0, 1, 1, 2, 3]);
        png_chunk(&mut photo, b"IEND", &[]);
        assert_eq!(cleaned(&photo), photo);
    }

    #[test]
    fn a_plain_webp_is_only_its_picture() {
        for name in [b"VP8 ", b"VP8L"] {
            let mut photo = b"RIFF\x14\0\0\0WEBP".to_vec();
            put_webp_chunk(&mut photo, name, &[1, 2, 3, 4, 5, 6, 7]).unwrap();
            assert_eq!(cleaned(&photo), photo);
            put_webp_chunk(&mut photo, b"EXIF", SECRET).unwrap();
            let length = photo.len() as u32 - 8;
            photo[4..8].copy_from_slice(&length.to_le_bytes());
            assert!(!holds(&cleaned(&photo), SECRET));
        }
    }

    #[test]
    fn a_damaged_or_cut_off_photo_is_refused() {
        for photo in [jpeg_photo(6), png_photo(6), webp_photo(6)] {
            let kind = Kind::of(&photo).unwrap();
            let end = photo.len() - SECRET.len() - if kind == Kind::Jpeg { 12 } else { 0 };
            assert!(clean(kind, &photo[..end]).is_ok(), "{kind:?}");
            for length in 0..end {
                assert_eq!(clean(kind, &photo[..length]), Err(Unreadable), "{kind:?} cut off after {length}");
            }
        }
        // A pixel that changed on the disk.
        let mut photo = png_photo(1);
        let at = photo.windows(4).position(|w| w == b"IDAT").unwrap();
        photo[at + 6] ^= 1;
        assert_eq!(clean(Kind::Png, &photo), Err(Unreadable));
    }

    #[test]
    fn what_a_file_is_is_told_by_its_content() {
        assert_eq!(Kind::of(&jpeg_photo(1)), Some(Kind::Jpeg));
        assert_eq!(Kind::of(&png_photo(1)), Some(Kind::Png));
        assert_eq!(Kind::of(&webp_photo(1)), Some(Kind::WebP));
        for other in [&b""[..], b"\xFF\xD8", b"%PDF-1.7 holiday", b"GIF89a", b"RIFF\0\0\0\0WAVEfmt ", b"PK\x03\x04", b"RIFF"] {
            assert_eq!(Kind::of(other), None);
        }
    }
}
