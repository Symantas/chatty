// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Standard input on Linux and macOS.
#![allow(unsafe_code)]

use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use crate::event::Event;
use crate::parse::Parser;

/// How soon the rest of a sequence follows its Esc. A person is slower.
const AFTER_ESC: Duration = Duration::from_millis(20);
/// How often to look at the terminal's size while nothing comes.
const LOOK: Duration = Duration::from_millis(100);

/// Standard input without a buffer.
pub struct Input(File);

impl Input {
    pub fn new() -> io::Result<Input> {
        Ok(Input(io::stdin().as_fd().try_clone_to_owned()?.into()))
    }
}

impl Read for Input {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.0.read(bytes)
    }
}

pub struct Terminal {
    parser: Parser,
    next: Option<Event>,
    size: Option<(u16, u16)>,
}

impl Terminal {
    pub fn new() -> Terminal {
        Terminal { parser: Parser::new(), next: None, size: size() }
    }

    pub fn take(&mut self) -> Option<Event> {
        self.next.take()
    }

    pub fn poll(&mut self, within: Duration) -> io::Result<bool> {
        let start = Instant::now();
        loop {
            if self.next.is_none() {
                self.next = self.parser.next_event();
            }
            let now = size();
            if self.next.is_none() && now.is_some() && now != self.size {
                self.size = now;
                self.next = now.map(|(columns, rows)| Event::Resize(columns, rows));
            }
            if self.next.is_some() {
                return Ok(true);
            }
            let left = within.saturating_sub(start.elapsed());
            let esc = self.parser.waits_after_esc();
            if ready(if esc { AFTER_ESC } else { left.min(LOOK) })? {
                self.read()?;
            } else if esc {
                self.next = self.parser.take_esc();
            } else if left.is_zero() {
                return Ok(false);
            }
        }
    }

    fn read(&mut self) -> io::Result<()> {
        if !io::stdin().is_terminal() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "standard input is no terminal"));
        }
        let mut bytes = [0; 1024];
        let read = Input::new()?.read(&mut bytes);
        if let Ok(count) = read {
            self.parser.push(&bytes[..count]);
        }
        bytes.zeroize();
        match read {
            Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
            Err(e) if e.kind() != io::ErrorKind::Interrupted => Err(e),
            _ => Ok(()),
        }
    }
}

/// Whether there is something to read, or nothing more ever will be.
fn ready(within: Duration) -> io::Result<bool> {
    let mut input = libc::pollfd { fd: libc::STDIN_FILENO, events: libc::POLLIN, revents: 0 };
    // (rounded up, or the last part of a millisecond would be spent asking again and again)
    let milliseconds = within.as_nanos().div_ceil(1_000_000).try_into().unwrap_or(libc::c_int::MAX);
    // SAFETY: one pollfd, which outlives the call.
    match unsafe { libc::poll(&mut input, 1, milliseconds) } {
        -1 => match io::Error::last_os_error() {
            e if e.kind() == io::ErrorKind::Interrupted => Ok(false),
            e => Err(e),
        },
        count => Ok(count > 0),
    }
}

/// The terminal's columns and rows.
fn size() -> Option<(u16, u16)> {
    let mut size = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: TIOCGWINSZ writes a winsize, which outlives the call.
    let result = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) };
    (result == 0 && size.ws_col > 0 && size.ws_row > 0).then_some((size.ws_col, size.ws_row))
}
