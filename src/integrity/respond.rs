// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What Chatty does with what was found: it tells you, locks its screen, or stops.

use super::*;
use std::collections::HashSet;
use std::io::{IsTerminal, Write};
use std::sync::mpsc;

/// The exit status after tampering (EX_SOFTWARE).
pub const TAMPER_EXIT: i32 = 70;
/// The same, where the launcher of the chat is to say what comes after a debugger, as this part can start no
/// program. It gives the first one to who started Chatty.
#[cfg(any(target_os = "linux", windows))]
pub(crate) const DEBUGGED_EXIT: i32 = 71;
#[cfg(any(target_os = "linux", windows))]
static LAUNCHER_ERASES: AtomicBool = AtomicBool::new(false);

/// From now on, the launcher erases after a debugger (see [`DEBUGGED_EXIT`]), if you chose that.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn launcher_erases() {
    LAUNCHER_ERASES.store(true, Ordering::SeqCst);
}

/// Whether Chatty is about to stop: its last words are still to come.
static STOPPING: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "linux")]
pub(crate) fn stopping() -> bool {
    STOPPING.load(Ordering::SeqCst)
}

/// How long stopping may take. A terminal that takes no more text, or a thread
/// a debugger halted, could hold it up for ever.
const STOP_WITHIN: Duration = Duration::from_secs(3);
/// How much of that what `before_stop` was given may take.
const ACTIONS_WITHIN: Duration = Duration::from_secs(1);

/// How long locking the screen may take, before Chatty stops instead.
const LOCK_WITHIN: Duration = Duration::from_secs(1);
/// Notices kept until the chat shows them; older ones than this are enough.
const MAX_NOTICES: usize = 20;

/// The one place where findings from the checks arrive, graded. Those that stop
/// Chatty all go through [`tamper`], also from elsewhere.
pub(super) fn respond(findings: &Findings) {
    for finding in findings.all().iter().filter(|finding| finding.strength() == Strength::Notify) {
        tell_once(finding);
    }
    let Some(serious) = findings.at_least(Strength::Lock) else { return };
    if serious.strength() == Strength::Stop || !lock_screen(&serious) {
        tamper(serious);
    }
}

static NOTICES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// What there is to tell the user since the last call.
pub fn take_notices() -> Vec<String> {
    std::mem::take(&mut *lock(&NOTICES))
}

/// Say something in the chat, when there is one.
pub(crate) fn tell(notice: String) {
    let mut notices = lock(&NOTICES);
    if notices.len() < MAX_NOTICES {
        notices.push(notice);
    }
}

/// A look finds most things again each time: say them once, and so many at
/// most, or a program could fill the chat. A device is only found when it is new.
fn tell_once(finding: &Finding) {
    static TOLD: Mutex<Option<HashSet<Finding>>> = Mutex::new(None);
    if !matches!(finding, Finding::NewDevice(_)) {
        let mut told = lock(&TOLD);
        let told = told.get_or_insert_default();
        if told.len() >= MAX_NOTICES || !told.insert(finding.clone()) {
            return;
        }
    }
    tell(crate::protocol::printable(&finding.to_string(), 500));
}

type LockRequest = (Findings, mpsc::Sender<bool>);
/// The number of the registration, and where its thread takes requests.
static SCREEN: Mutex<Option<(u64, mpsc::Sender<LockRequest>)>> = Mutex::new(None);

/// The screen can be locked for as long as this is kept; see [`on_lock`].
#[must_use = "Chatty stops instead of locking once this is dropped"]
pub struct OnLock(u64);

impl Drop for OnLock {
    fn drop(&mut self) {
        let mut screen = lock(&SCREEN);
        if screen.as_ref().is_some_and(|(number, _)| *number == self.0) {
            *screen = None;
        }
    }
}

/// Have `action` cover the screen when a finding calls for that. It returns
/// whether it did, within `LOCK_WITHIN`; otherwise Chatty stops, as it does while
/// nothing is registered. It is called at every look for as long as the reason is
/// there, so it must not mind a screen that is locked already. It must not panic.
pub fn on_lock(mut action: impl FnMut(&Findings) -> bool + Send + 'static) -> OnLock {
    static NUMBER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let number = NUMBER.fetch_add(1, Ordering::SeqCst);
    let (sender, requests) = mpsc::channel::<LockRequest>();
    // A thread of its own: a screen that hangs must hold up nothing else.
    let thread = std::thread::Builder::new().name("chatty-lock".into()).spawn(move || {
        for (findings, answer) in requests {
            let _ = answer.send(action(&findings));
        }
    });
    if thread.is_ok() {
        *lock(&SCREEN) = Some((number, sender));
    }
    OnLock(number)
}

/// Whether the screen is locked now.
fn lock_screen(findings: &Findings) -> bool {
    let (answer, locked) = mpsc::channel();
    let asked = lock(&SCREEN).as_ref().is_some_and(|(_, screen)| screen.send((findings.clone(), answer)).is_ok());
    asked && locked.recv_timeout(LOCK_WITHIN).unwrap_or(false)
}

type Action = Box<dyn FnOnce() + Send>;
static BEFORE_STOP: Mutex<Vec<Action>> = Mutex::new(Vec::new());

/// Have `action` done when tampering stops Chatty, once the keys are wiped: end
/// a program that Chatty started, say, which would outlive it. All actions
/// together have `ACTIONS_WITHIN`. They must not panic: in a release build that
/// would end Chatty before it said why.
pub fn before_stop(action: impl FnOnce() + Send + 'static) {
    lock(&BEFORE_STOP).push(Box::new(action));
}

/// Where a part that nobody hears tells why it stops, while it starts.
#[cfg(windows)]
static SAY: Mutex<Option<Box<dyn FnOnce(String) + Send>>> = Mutex::new(None);

#[cfg(windows)]
pub(crate) fn say_before_stop(say: Option<Box<dyn FnOnce(String) + Send>>) {
    *lock(&SAY) = say;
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

/// The home to erase when a debugger is found, if you chose that.
static ERASE: Mutex<Option<std::path::PathBuf>> = Mutex::new(None);

/// Whether a debugger on this Chatty, unlocked now, is a reason to erase the keys in `home`
/// from the disk too (`chatty guard erase`). None: it is not, which is how Chatty starts.
pub fn erase_on_debugger(home: Option<std::path::PathBuf>) {
    #[cfg(any(target_os = "linux", windows))]
    if let Some(launcher) = crate::parts::launcher::does_the_rest() {
        if lock(&ERASE).is_some() != home.is_some() {
            launcher.erase_on_debugger(home.is_some());
        }
    }
    *lock(&ERASE) = home;
}

/// The home to erase after `findings`. Only a debugger that is attached to Chatty is proof
/// enough. Any program can have the name of a spy tool, or look like one in another way: if
/// that could erase your key, any program could.
pub(super) fn to_erase(findings: &Findings) -> Option<std::path::PathBuf> {
    let debugger = findings.all().iter().any(|finding| matches!(finding, Finding::Debugger(_)));
    lock(&ERASE).clone().filter(|_| debugger)
}

/// The full-screen app may own the terminal: give it back, so that what follows is seen.
pub(crate) fn give_back_terminal() {
    if std::io::stderr().is_terminal() {
        let _ = crossterm::terminal::disable_raw_mode();
        let _ = crossterm::execute!(
            std::io::stderr(),
            crossterm::event::DisableMouseCapture,
            crossterm::event::DisableFocusChange,
            crossterm::event::DisableBracketedPaste,
            crossterm::terminal::LeaveAlternateScreen,
            crossterm::cursor::Show
        );
    }
}

/// Stop Chatty after tampering: wipe the keys, say why, exit with `TAMPER_EXIT`.
pub fn tamper(findings: impl Into<Findings>) -> ! {
    // Several threads may notice at once: the first stops Chatty, the others wait for it.
    if STOPPING.swap(true, Ordering::SeqCst) {
        crate::hardening::poison();
        // But not for ever: that one may be halted, and the timer with it.
        std::thread::sleep(STOP_WITHIN + Duration::from_secs(1));
        exit_at_once();
    }
    EXIT.run_after(STOP_WITHIN, || exit_at_once());
    // (what you read and wrote first: a debugger halts Chatty again as it ends, and reads what is left)
    let _ = crate::app::wipe_now();
    let keys = if crate::locked::wipe_all() {
        "wiped its keys from memory and stopped"
    } else {
        "stopped, and its keys are gone from memory with it (one was in use, so it could not be wiped first)"
    };
    // (no key can be used any more: noise goes where this thread had them)
    crate::hardening::poison();
    let findings = findings.into();
    let (done, wait) = mpsc::channel::<()>();
    let (noted, found) = (done.clone(), findings.clone());
    // (a thread of its own: a disk that hangs must not keep the actions from being done)
    let _ = std::thread::Builder::new().name("chatty-note".into()).spawn(move || {
        note::leave(&found);
        drop(noted);
    });
    let actions = std::mem::take(&mut *lock(&BEFORE_STOP));
    if !actions.is_empty() {
        let _ = std::thread::Builder::new().name("chatty-stop".into()).spawn(move || {
            actions.into_iter().for_each(|action| action());
            drop(done);
        });
    } else {
        drop(done);
    }
    let _ = wait.recv_timeout(ACTIONS_WITHIN); // nothing is ever sent: it ends when `done` and `noted` are gone
    give_back_terminal();
    #[cfg(windows)]
    if let Some(say) = lock(&SAY).take() {
        say(findings.to_string());
    }
    // Not eprintln, which panics if nobody can hear it.
    let _ = writeln!(std::io::stderr(), "\nchatty: {}.\nChatty {keys}, so whoever did this cannot take them from here on.", findings);
    forget_typed();
    #[cfg(any(target_os = "linux", windows))]
    if LAUNCHER_ERASES.load(Ordering::SeqCst) && findings.all().iter().any(|finding| matches!(finding, Finding::Debugger(_))) {
        if let Some(launcher) = crate::parts::launcher::does_the_rest() {
            launcher.debugged();
        }
        std::process::exit(DEBUGGED_EXIT);
    }
    if let Some(home) = to_erase(&findings) {
        crate::cli::count_down(&home);
    }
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
