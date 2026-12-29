// Copyright (c) 2026 Symantas. Free for noncommercial use: PolyForm Noncommercial 1.0.0. See the file LICENSE beside src/.

//! Reads what a person types at a terminal, or what a program sends through a pipe, and keeps
//! no copy of it: every buffer in here is overwritten as soon as its bytes were handed on.
//!
//! - [`poll`] and [`read`]: keys, pastes, the mouse and the focus, for a terminal in raw mode.
//! - [`read_line`]: a line of standard input, from a terminal in its usual mode, a pipe or a file.
//! - [`Editor`]: a line being typed, with a cursor and a history.
//!
//! ```no_run
//! # fn main() -> std::io::Result<()> {
//! // One line, of at most 1024 bytes. It is overwritten when `token` is dropped.
//! if let Some(token) = secret_input::read_line(1024)? {
//!     println!("{} bytes", token.len());
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # What it does not do
//!
//! - **Hide what is typed.** [`read_line`] leaves the terminal as it is, so a terminal shows the line. To ask for
//!   a passphrase, turn on raw mode with a crate such as `crossterm` and use [`read`]: `examples/passphrase.rs`.
//! - **Wipe what others keep**: the system, the terminal, or your own program. An [`Event`] is yours once you have
//!   it. A [`Pasted`] text wipes itself when dropped, a single key does not, and the last one may stay in here until
//!   the next event. Nor can it reach what the compiler leaves in registers and on the stack.
//! - **Keep secrets out of swap, core dumps or a debugger.** Use your system's means for that.
//! - **Hide keys from `{:?}`.** A [`KeyEvent`] shows its character there: don't log events.
//!
//! # One reader
//!
//! It reads standard input itself, past the buffer of [`std::io::stdin`]: use one of the two, not both. Read events
//! from one thread: while [`read`] or [`poll`] waits, another call of either waits for it. Only [`wake`] does not.
//!
//! # Systems
//!
//! Linux and Windows, where Chatty's tests run it. Other Unix systems should work, but are not tested.

#[cfg(not(any(unix, windows)))]
compile_error!("secret-input reads the terminals of Unix and Windows only");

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
/// What [`read_line`], [`Editor::take`] and [`Drawn`] give you: it overwrites its text when dropped.
pub use zeroize::Zeroizing;

/// The example in the README, tried as a test.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

#[cfg(unix)]
use unix::Terminal;
#[cfg(windows)]
use windows::Terminal;

static TERMINAL: Mutex<Option<Terminal>> = Mutex::new(None);

fn terminal() -> MutexGuard<'static, Option<Terminal>> {
    TERMINAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether there is an event to [`read`], waiting for one at most this long. The terminal has to be in raw mode.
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

/// The next event, however long it takes: [`wake`] does not end this.
/// An error: standard input is no terminal, or it is gone.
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
