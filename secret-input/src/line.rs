// Copyright (c) 2026 Symantas. Free for noncommercial use: PolyForm Noncommercial 1.0.0. See the file LICENSE beside src/.

//! Lines of standard input, read byte by byte: so nothing is read ahead, and no buffer keeps a
//! line that came before. (A program started later gets what comes after it, too.)

use std::io::{self, Read};

use zeroize::{Zeroize, Zeroizing};

use crate::wiped::Wiped;

/// The error of a line longer than allowed. Its rest is still to be read.
#[derive(Debug)]
pub struct TooLong;

impl std::fmt::Display for TooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the line is too long")
    }
}

impl std::error::Error for TooLong {}

/// The next line of standard input, without its end, or None at the end of the input. At most
/// `most` bytes: a longer one is an error ([`TooLong`]), and so is one that is no UTF-8.
/// What is left of a line that is too long comes as the next one, so don't just ask again.
///
/// At a terminal the system shows what is typed: see the [crate's own page](crate#what-it-does-not-do).
pub fn read_line(most: usize) -> io::Result<Option<Zeroizing<String>>> {
    #[cfg(unix)]
    let mut input = crate::unix::Input::new()?;
    #[cfg(windows)]
    let mut input = crate::windows::Input::new()?;
    line_from(&mut input, most)
}

/// The next line of `input`, as [`read_line`]. It asks for one byte at a time.
pub fn line_from(input: &mut impl Read, most: usize) -> io::Result<Option<Zeroizing<String>>> {
    let mut line = Wiped::with_capacity(most.min(256));
    let mut byte = [0];
    let mut any = false;
    let result = loop {
        match input.read(&mut byte) {
            Ok(0) if any => break Ok(()),
            Ok(0) => return Ok(None),
            Ok(_) => any = true,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => break Err(e),
        }
        match byte {
            [b'\n'] => break Ok(()),
            // (one more, which may be the \r of its end)
            _ if line.len() > most => break Err(io::Error::new(io::ErrorKind::InvalidData, TooLong)),
            _ => line.push(&byte),
        }
    };
    byte.zeroize();
    result?;
    if line.last() == Some(&b'\r') {
        let end = line.len() - 1;
        line.truncate(end);
    }
    if line.len() > most {
        return Err(io::Error::new(io::ErrorKind::InvalidData, TooLong));
    }
    if std::str::from_utf8(&line).is_err() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "the line is not valid UTF-8 text"));
    }
    Ok(Some(Zeroizing::new(line.into_text())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_end_as_on_any_system_and_nothing_is_read_ahead() {
        let mut input = &b"one\r\n\ntwo\rx\nlast"[..];
        let mut next = || line_from(&mut input, 100).unwrap().map(|line| line.to_string());
        assert_eq!(next().as_deref(), Some("one"));
        assert_eq!(next().as_deref(), Some(""));
        assert_eq!(next().as_deref(), Some("two\rx"));
        assert_eq!(next().as_deref(), Some("last"));
        assert_eq!(next(), None);
        let mut input = &b"a\nb\n"[..];
        line_from(&mut input, 9).unwrap();
        assert_eq!(input, b"b\n");
    }

    #[test]
    fn what_is_too_long_or_no_text_is_an_error() {
        let too_long = |text: &str| line_from(&mut text.as_bytes(), 4).is_err_and(|e| e.get_ref().is_some_and(|e| e.is::<TooLong>()));
        assert!(!too_long("four\r\n") && !too_long("four") && !too_long("ąč\n"));
        assert!(too_long("fives\r\n") && too_long("fives") && too_long(&"x".repeat(1000)));
        assert!(line_from(&mut &b"\xff\n"[..], 4).is_err());
    }
}
