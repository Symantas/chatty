// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Reads what a person types at a terminal, or what a program sends through a pipe, and keeps
//! no copy of it: every buffer in here is overwritten as soon as its bytes were handed on.
//!
//! - [`poll`] and [`read`]: keys, pastes, the mouse and the focus, for a terminal in raw mode.
//! - [`read_line`]: a line of standard input, from a terminal in its usual mode, a pipe or a file.
//! - [`Editor`]: a line being typed, with a cursor and a history.
//!
//! What it can't do: wipe what the system, the terminal or your own program keep. An [`Event`] is
//! yours once you have it: a [`Pasted`] text wipes itself when dropped, a single key does not.
//!
//! Reads standard input itself, past the buffer of [`std::io::stdin`]: use one of the two, not both.

mod editor;
mod event;
mod line;
mod parse;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
mod wiped;

use std::io;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

pub use editor::{Did, Drawn, Editor};
pub use event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind, Pasted};
pub use line::{line_from, read_line, TooLong};
pub use parse::Parser;

#[cfg(unix)]
use unix::Terminal;
#[cfg(windows)]
use windows::Terminal;

static TERMINAL: Mutex<Option<Terminal>> = Mutex::new(None);

fn terminal() -> MutexGuard<'static, Option<Terminal>> {
    TERMINAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether there is an event to [`read`], waiting for one at most this long.
/// An error: standard input is no terminal, or it is gone.
pub fn poll(within: Duration) -> io::Result<bool> {
    terminal().get_or_insert_with(Terminal::new).poll(within)
}

/// Have [`wake`] end a [`poll`] from now on. False: it can't, here. Only for a program that then calls it whenever
/// the terminal's size changes (`SIGWINCH`): `poll` looks at that by itself only seldom from then on, which spares the battery.
pub fn can_wake() -> bool {
    #[cfg(unix)]
    return unix::can_wake();
    #[cfg(not(unix))]
    false
}

/// See [`can_wake`]. From any thread.
pub fn wake() {
    #[cfg(unix)]
    unix::wake();
}

/// The next event, however long it takes.
pub fn read() -> io::Result<Event> {
    let mut terminal = terminal();
    let terminal = terminal.get_or_insert_with(Terminal::new);
    loop {
        if terminal.poll(Duration::from_secs(1))? {
            if let Some(event) = terminal.take() {
                return Ok(event);
            }
        }
    }
}
