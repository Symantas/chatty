// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What Chatty does once tampering was found: it stops.

use super::*;
use std::io::{IsTerminal, Write};
use std::sync::mpsc;

/// The exit status after tampering (EX_SOFTWARE).
pub const TAMPER_EXIT: i32 = 70;
/// How long stopping may take. A terminal that takes no more text, or a thread
/// a debugger halted, could hold it up for ever.
const STOP_WITHIN: Duration = Duration::from_secs(3);
/// How much of that what `before_stop` was given may take.
const ACTIONS_WITHIN: Duration = Duration::from_secs(1);

type Action = Box<dyn FnOnce() + Send>;
static BEFORE_STOP: Mutex<Vec<Action>> = Mutex::new(Vec::new());

/// Have `action` done when tampering stops Chatty, once the keys are wiped: end
/// a program that Chatty started, say, which would outlive it. All actions
/// together have `ACTIONS_WITHIN`. They must not panic: in a release build that
/// would end Chatty before it said why.
pub fn before_stop(action: impl FnOnce() + Send + 'static) {
    lock(&BEFORE_STOP).push(Box::new(action));
}

/// A thread that waits for something to do later. It is there before anything
/// is found, because a debugger can halt Chatty as it starts a new thread.
pub(super) struct Timer(Mutex<Option<mpsc::Sender<(Duration, Action)>>>);

/// Reports what was found so far, if the checks are held up.
pub(super) static REPORT: Timer = Timer(Mutex::new(None));
/// Ends Chatty, if stopping it is held up.
static EXIT: Timer = Timer(Mutex::new(None));

pub(super) fn start_timers() {
    for timer in [&REPORT, &EXIT] {
        *lock(&timer.0) = Timer::start();
    }
}

impl Timer {
    fn start() -> Option<mpsc::Sender<(Duration, Action)>> {
        let (sender, receiver) = mpsc::channel::<(Duration, Action)>();
        let thread = std::thread::Builder::new().name("chatty-timer".into()).spawn(move || {
            for (wait, action) in receiver {
                std::thread::sleep(wait);
                action();
            }
        });
        thread.is_ok().then_some(sender)
    }

    /// Do `action` once `wait` is over. False if no thread could be had for it.
    pub(super) fn run_after(&self, wait: Duration, action: impl FnOnce() + Send + 'static) -> bool {
        let mut sender = lock(&self.0);
        if sender.is_none() {
            *sender = Timer::start(); // tampering was noticed before the watchdog started
        }
        sender.as_ref().is_some_and(|sender| sender.send((wait, Box::new(action))).is_ok())
    }
}

/// Stop Chatty after tampering: wipe the keys, say why, exit with `TAMPER_EXIT`.
pub fn tamper(findings: impl Into<Findings>) -> ! {
    // Several threads may notice at once: the first stops Chatty, the others wait for it.
    static STOPPING: AtomicBool = AtomicBool::new(false);
    if STOPPING.swap(true, Ordering::SeqCst) {
        loop {
            std::thread::park();
        }
    }
    EXIT.run_after(STOP_WITHIN, || exit_at_once());
    let keys = if crate::locked::wipe_all() {
        "wiped its keys from memory and stopped"
    } else {
        "stopped, and its keys are gone from memory with it (one was in use, so it could not be wiped first)"
    };
    let actions = std::mem::take(&mut *lock(&BEFORE_STOP));
    if !actions.is_empty() {
        let (done, wait) = mpsc::channel::<()>();
        let _ = std::thread::Builder::new().name("chatty-stop".into()).spawn(move || {
            actions.into_iter().for_each(|action| action());
            drop(done);
        });
        let _ = wait.recv_timeout(ACTIONS_WITHIN); // nothing is ever sent: it ends when `done` is gone
    }
    // The full-screen app may own the terminal: give it back, so this is seen.
    if std::io::stderr().is_terminal() {
        let _ = crossterm::terminal::disable_raw_mode();
        let _ = crossterm::execute!(
            std::io::stderr(),
            crossterm::event::DisableMouseCapture,
            crossterm::terminal::LeaveAlternateScreen,
            crossterm::cursor::Show
        );
    }
    // Not eprintln, which panics if nobody can hear it.
    let _ = writeln!(
        std::io::stderr(),
        "\nchatty: {}.\nChatty {keys}, so whoever did this cannot take them from here on.\n\
         (To debug Chatty on purpose, set {ALLOW_DEBUGGING}=1.)",
        findings.into()
    );
    forget_typed();
    std::process::exit(TAMPER_EXIT)
}

/// Drop what was typed but not read yet: half a message to a friend would land
/// in the shell that Chatty was started from, and Enter would run it.
#[allow(unsafe_code)]
fn forget_typed() {
    if !std::io::stdin().is_terminal() {
        return;
    }
    #[cfg(unix)]
    // SAFETY: plain calls on standard input, which is open. In the background,
    // tcflush would halt Chatty (SIGTTOU), and what is typed is not for it.
    unsafe {
        if libc::tcgetpgrp(libc::STDIN_FILENO) == libc::getpgrp() {
            libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
        }
    }
    #[cfg(windows)]
    // SAFETY: plain calls on this process's own console input.
    unsafe {
        use crate::winapi::*;
        FlushConsoleInputBuffer(GetStdHandle(STD_INPUT_HANDLE));
    }
}

/// End the process without the clean-up of `std::process::exit`, which waits
/// for a thread that is already exiting.
#[allow(unsafe_code)]
fn exit_at_once() -> ! {
    #[cfg(unix)]
    // SAFETY: _exit only ends the process.
    unsafe {
        libc::_exit(TAMPER_EXIT)
    }
    #[cfg(windows)]
    // SAFETY: ends this process only; the handle is the constant for it.
    unsafe {
        use crate::winapi::*;
        TerminateProcess(GetCurrentProcess(), TAMPER_EXIT as u32);
    }
    #[cfg(not(unix))]
    std::process::abort()
}
