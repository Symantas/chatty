// Copyright (c) 2026 Symantas. Free for noncommercial use: PolyForm Noncommercial 1.0.0. See the file LICENSE beside src/.

//! Standard input on Linux and macOS.
#![allow(unsafe_code)]

use std::fs::File;
use std::io::{self, IsTerminal, PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use crate::event::Event;
use crate::parse::Parser;

/// How soon the rest of a sequence follows its Esc. A person is slower.
const AFTER_ESC: Duration = Duration::from_millis(20);
/// How often to look at the terminal's size while nothing comes,
const LOOK: Duration = Duration::from_millis(100);
/// and where [`wake`] is called when it changes.
const LOOK_IF_TOLD: Duration = Duration::from_secs(2);

/// What [`wake`] writes to and a wait listens to, once [`can_wake`] made it.
static WAKER: OnceLock<Option<(PipeReader, PipeWriter)>> = OnceLock::new();
/// Something is in it, or about to be.
static WOKEN: AtomicBool = AtomicBool::new(false);

pub fn can_wake() -> bool {
    WAKER.get_or_init(|| io::pipe().ok()).is_some()
}

pub fn wake() {
    if let Some(Some((_, writer))) = WAKER.get() {
        // (never more than two bytes in it, so this never waits)
        if !WOKEN.swap(true, Ordering::SeqCst) {
            let _ = (&*writer).write_all(&[0]);
        }
    }
}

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
            let look = if matches!(WAKER.get(), Some(Some(_))) { LOOK_IF_TOLD } else { LOOK };
            let ready = ready(if esc { AFTER_ESC } else { left.min(look) })?;
            if ready == Ready::Input {
                self.read()?;
            } else if ready == Ready::Woken {
                if !esc && size() == self.size {
                    return Ok(false); // whoever woke it wants to know at once
                }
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

#[derive(PartialEq, Eq)]
enum Ready {
    /// There is something to read, or nothing more ever will be.
    Input,
    Woken,
    No,
}

fn ready(within: Duration) -> io::Result<Ready> {
    let waker = WAKER.get().and_then(Option::as_ref);
    let wait_for = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // (one that is below zero is passed over)
    let mut both = [wait_for(libc::STDIN_FILENO), wait_for(waker.map_or(-1, |(reader, _)| reader.as_raw_fd()))];
    // (rounded up, or the last part of a millisecond would be spent asking again and again)
    let milliseconds = within.as_nanos().div_ceil(1_000_000).try_into().unwrap_or(libc::c_int::MAX);
    // SAFETY: two pollfds, which outlive the call.
    if unsafe { libc::poll(both.as_mut_ptr(), 2, milliseconds) } == -1 {
        return match io::Error::last_os_error() {
            e if e.kind() == io::ErrorKind::Interrupted => Ok(Ready::No),
            e => Err(e),
        };
    }
    if both[0].revents != 0 {
        return Ok(Ready::Input);
    }
    match waker.filter(|_| both[1].revents != 0) {
        Some((reader, _)) => {
            WOKEN.store(false, Ordering::SeqCst); // (first: a call that comes now writes another)
            (&*reader).read_exact(&mut [0])?;
            Ok(Ready::Woken)
        }
        None => Ok(Ready::No),
    }
}

/// The terminal's columns and rows.
fn size() -> Option<(u16, u16)> {
    let mut size = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: TIOCGWINSZ writes a winsize, which outlives the call.
    let result = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) };
    (result == 0 && size.ws_col > 0 && size.ws_row > 0).then_some((size.ws_col, size.ws_row))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// However often it is woken, and whatever else is there to read, nothing is lost or left over.
    #[test]
    fn a_wait_ends_when_it_is_woken() {
        assert!(can_wake());
        let woken = || {
            let start = Instant::now();
            // (standard input may be at its end here, which counts as something to read)
            matches!(ready(Duration::from_secs(20)), Ok(Ready::Woken | Ready::Input)) && start.elapsed() < Duration::from_secs(10)
        };
        (0..100_000).for_each(|_| wake()); // (more than a pipe holds)
        assert!(woken());
        let later = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            wake();
        });
        assert!(woken());
        later.join().unwrap();
    }
}
