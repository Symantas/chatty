// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! On Windows and Linux, `chatty` is two processes: a small starter, and the Chatty that it creates.
//!
//! # Windows
//!
//! Windows closes a process to your other programs by an access list. One that starts as usual gets
//! an open list, and can only close itself once it runs. A program that opened it before that, or that
//! started it, keeps what it got: it could read Chatty's memory for as long as Chatty is open.
//! So the starter creates the real Chatty with closed lists: the process, its first thread, its token,
//! and every thread it makes later. Nobody can open that one, from before its first instruction. The
//! starter itself has a handle to it that can do everything, as whoever creates a process does. It
//! swaps that for one that can only wait, before Chatty runs. After that it passes on how Chatty
//! ended, and holds no secrets.
//!
//! For a chat, the Chatty made so is the launcher, and makes the others (see [`crate::parts`]), the key holder in the
//! same way. So whoever has a handle to the starter, as the program that started it does, has none to any part.
//!
//! What this leaves: the starter is an ordinary program until it has closed itself. One that gets
//! into it before it has given up its handle still gets into Chatty. That is a race of a moment, at each
//! start, in place of an open door. Chatty looks for the handle that such a program would hold as its
//! watch begins (see `integrity`), and doesn't unlock your keys next to one.
//!
//! # Linux
//!
//! Linux closes a locked Chatty by the mode of its file, from the first instruction (see `lockdown::sums`),
//! but not one that isn't locked. And who starts Chatty under a debugger can still have it do as they
//! like, so also open itself, and let go. So the starter only closes itself, and has Chatty go on in a
//! child, with memory that was never open to anyone. Whoever opened the starter's to read has nothing
//! in it. What they changed in the starter before is in the child too: so a locked Chatty that was
//! opened as it started keeps your keys locked (`hardening::closed_from_start`).
//!
//! What this leaves: who starts a program controls it until its first instruction, and no program can
//! always tell that from inside. The kernel guard doesn't let it begin.
//!
//! Elsewhere there is no starter.

/// Go on as the starter, if that is what this process is to be: Some is how Chatty ended.
/// None: this process is Chatty itself. To be called before anything else, and before there is a thread.
pub fn run(arguments: &[String]) -> Option<i32> {
    #[cfg(windows)]
    return crate::parts::launcher::dialog::run(arguments).or_else(|| windows::run(arguments));
    #[cfg(target_os = "linux")]
    return linux::run(arguments);
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = arguments;
        None
    }
}

/// Whether Chatty was closed to other programs before its first instruction, or why not.
/// None where that is not up to a starter.
pub fn closed_from_start() -> Option<Result<(), String>> {
    #[cfg(windows)]
    return Some(windows::closed_from_start());
    #[cfg(not(windows))]
    None
}

/// Whether Chatty began here, and not as a library, so that it has its other parts for a chat.
#[cfg(windows)]
pub(crate) fn was_asked() -> bool {
    windows::was_asked()
}

/// Why the starter could not close Chatty before its first instruction, if it tried and could not.
pub fn failed() -> Option<String> {
    #[cfg(windows)]
    return windows::failed();
    #[cfg(not(windows))]
    None
}

/// Have the signals reach this process, and the programs that come from it, as any other's do.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn hear_signals() {
    // SAFETY: a set of signals that sigemptyset fills in before its use.
    unsafe {
        let mut none = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::pthread_sigmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
    }
}

/// Have the starter see what there is to see, which waits for a signal.
#[cfg(any(target_os = "linux", windows))]
#[allow(unsafe_code)]
pub(crate) fn look_now() {
    #[cfg(target_os = "linux")]
    // SAFETY: plain numbers. The starter takes this signal only when it waits for it, and nothing else heeds it.
    unsafe {
        libc::kill(libc::getpid(), libc::SIGCHLD)
    };
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux {
    use crate::parts::channel::{self, Channel};
    use crate::parts::launcher::{lanes, Lanes, Launcher, Pids, Serving};
    use crate::sandbox::{self, Allowed, Part};
    use std::io::{Error, Write};
    use std::os::fd::{AsFd, AsRawFd};
    use std::ptr::null_mut;
    use std::time::{Duration, Instant};

    /// What someone may send the process that they started, and mean Chatty.
    /// (Not what stops it, as Ctrl-Z does: the terminal sends that to both.)
    const PASSED_ON: [libc::c_int; 8] =
        [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGUSR1, libc::SIGUSR2, libc::SIGWINCH, libc::SIGCONT];

    pub fn run(arguments: &[String]) -> Option<i32> {
        // `wipe --wait-for` (cli/wipe.rs) waits for a child of the very process it is run in, and does nothing else.
        let waits = matches!(arguments, [_, _, wipe, wait, pid] if wipe == "wipe" && wait == "--wait-for" && pid.parse::<u32>().is_ok())
            && arguments[0] == "--home";
        let as_it_is = crate::integrity::allow_debugging() || crate::cli::for_administrator(arguments);
        if as_it_is || waits {
            return None;
        }
        crate::lockdown::sums::look_at_birth(); // before this process closes itself
        start(crate::cli::may_chat(arguments)).unwrap_or_else(|why| {
            eprintln!("error: Chatty can't go on in memory that was never open to other programs, so it does not start: {why}");
            Some(1)
        })
    }

    fn failed(what: &str) -> String {
        format!("{what}: {}", Error::last_os_error())
    }

    /// Go on in a child: there this gives None. Here it waits for how that ended.
    /// For a chat, there are others, one that speaks to the network and one that handles files (see [`crate::parts`]).
    fn start(chat: bool) -> Result<Option<i32>, String> {
        if chat {
            // What the program that started Chatty left open may lead anywhere, and is none of its parts' business, nor
            // of Tor's. (Nothing of ours is open yet.)
            sandbox::close_others(&[0, 1, 2])?;
            sandbox::count_filters();
        }
        // SAFETY: plain numbers, and sets of signals that sigemptyset fills in before their use.
        let (waited_for, before) = unsafe {
            if libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) != 0 {
                return Err(failed("the system does not close it"));
            }
            // Whoever started Chatty may have had it ignore this: then nobody would hear how the child ended.
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);
            let (mut waited_for, mut before) = (std::mem::zeroed(), std::mem::zeroed());
            libc::sigemptyset(&mut waited_for);
            for signal in PASSED_ON.into_iter().chain([libc::SIGCHLD]) {
                libc::sigaddset(&mut waited_for, signal);
            }
            // (before the fork, so that none is lost on the way)
            libc::sigprocmask(libc::SIG_BLOCK, &waited_for, &mut before);
            (waited_for, before)
        };
        let terminal = Terminal::now();
        if chat {
            crate::sandbox::fix_code(); // (before there is a second thread; the programs that it starts are not bound by it)
        }
        let links = if chat { Some(Links::new().map_err(|e| format!("the system refuses it a link: {e}"))?) } else { None };
        // (what one gets closes in the others: while they held an end of a link, nobody would see its owner end)
        let Some(chatty) = child(&before)? else {
            crate::hardening::closed_by_starter();
            if let Some(Links { key_holder, .. }) = links {
                let launcher = std::sync::Arc::new(Launcher::new(key_holder.launcher).map_err(|e| e.to_string())?);
                crate::parts::give(crate::parts::Others { launcher, network: key_holder.network, files: key_holder.files }, None);
            }
            return Ok(None);
        };
        let mut children = Children { chatty, others: vec![], failed: None, terminal, serving: None };
        let Some(Links { launcher, key_holder, network, files }) = links else { return wait(children, &waited_for).map(Some) };
        drop(key_holder);
        for part in [Part::Network, Part::Files] {
            match child(&before).inspect_err(|_| children.kill())? {
                Some(pid) => children.others.push((part, pid)),
                None => {
                    let ended = if part == Part::Network { be_network(network) } else { be_files(files) };
                    std::process::exit(if ended.is_ok() { 0 } else { 1 });
                }
            }
        }
        drop((network, files));
        let number = |wanted| children.others.iter().find(|(part, _)| *part == wanted).map_or(0, |(_, pid)| *pid);
        let of = |pid: libc::pid_t| pid.unsigned_abs();
        let pids = Pids { key_holder: of(chatty), network: of(number(Part::Network)), files: of(number(Part::Files)) };
        // If somebody gets into this one, it stops, and has to take the others with it: they end by themselves when it
        // does, but not where it goes on as something else (see `cli::wipe`).
        crate::integrity::before_stop(move || {
            [pids.key_holder, pids.network, pids.files].into_iter().for_each(|pid| {
                // SAFETY: plain numbers. They are children of this process, which waits for none any more.
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            });
            crate::tor::stop_all();
        });
        // From here on, this process does what the others may not. (Its threads wait for no signal: this one does.)
        crate::hardening::closed_by_starter();
        let limited = crate::hardening::harden_part(|| sandbox::enter(Part::Launcher, &Allowed::default()));
        let serving = limited
            .and_then(|()| Serving::start(launcher.key_holder, launcher.network, Some(launcher.files), pids).map_err(|e| e.to_string()));
        let serving = serving.inspect_err(|_| children.kill())?;
        children.serving = Some(serving);
        wait(children, &waited_for).map(Some)
    }

    /// What the parts of a chat speak over: the ends of each.
    struct Links {
        launcher: OfLauncher,
        key_holder: OfKeyHolder,
        network: OfNetwork,
        files: OfFiles,
    }

    struct OfLauncher {
        key_holder: Lanes,
        network: Channel,
        files: Channel,
    }

    struct OfKeyHolder {
        launcher: Lanes,
        network: Channel,
        files: [Channel; 3],
    }

    struct OfNetwork {
        key_holder: Channel,
        launcher: Channel,
    }

    struct OfFiles {
        key_holder: [Channel; 3],
        launcher: Channel,
    }

    impl Links {
        /// (Of each link, only the first end hands something over.)
        fn new() -> std::io::Result<Links> {
            let (launcher_key_holder, key_holder_launcher) = lanes()?;
            let (launcher_network, network_launcher) = channel::pair()?;
            let (launcher_files, files_launcher) = channel::pair()?;
            let (key_holder_network, network_key_holder) = channel::pair()?;
            let [(a, x), (b, y), (c, z)] = [channel::pair()?, channel::pair()?, channel::pair()?];
            Ok(Links {
                launcher: OfLauncher { key_holder: launcher_key_holder, network: launcher_network, files: launcher_files },
                key_holder: OfKeyHolder { launcher: key_holder_launcher, network: key_holder_network, files: [a, b, c] },
                network: OfNetwork { key_holder: network_key_holder, launcher: network_launcher },
                files: OfFiles { key_holder: [x, y, z], launcher: files_launcher },
            })
        }
    }

    /// Make a process that goes on from here, and ends when this one does. In it, this gives None; here, its number.
    fn child(signals: &libc::sigset_t) -> Result<Option<libc::pid_t>, String> {
        // SAFETY: plain numbers, and a set of signals that was filled in. Nothing has started a thread yet, so
        // the child of fork is whole, and may do anything.
        unsafe {
            let starter = libc::getpid();
            match libc::fork() {
                -1 => Err(failed("the system refuses it a process")),
                0 => {
                    // End one, and the other ends too.
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 || libc::getppid() != starter {
                        return Err("it would outlive its starter".into());
                    }
                    libc::sigprocmask(libc::SIG_SETMASK, signals, null_mut());
                    crate::sandbox::fix_code();
                    Ok(Some(0))
                }
                child => Ok(Some(child)),
            }
            .map(|child| child.filter(|&child| child != 0))
        }
    }

    /// Be the network part, to its end. It starts with no more than its two links: strangers speak to it.
    fn be_network(OfNetwork { key_holder, launcher }: OfNetwork) -> Result<(), String> {
        become_part(&[&key_holder, &launcher], || sandbox::enter(Part::Network, &Allowed::default()))?;
        crate::parts::network::run(key_holder, launcher).map_err(|e| e.to_string())
    }

    /// Be the part that handles files, to its end.
    fn be_files(OfFiles { key_holder, launcher }: OfFiles) -> Result<(), String> {
        let [receiving, sending, alive] = &key_holder;
        let mut folder = None;
        become_part(&[receiving, sending, alive, &launcher], || {
            folder = crate::parts::files::begin(receiving, |allowed| sandbox::enter(Part::Files, allowed))?;
            Ok(())
        })?;
        let Some(folder) = folder else { return Ok(()) }; // there was no chat
        crate::parts::files::run(key_holder, launcher, folder, None).map_err(|e| e.to_string())
    }

    /// Give up all that a part does not need: the terminal, the folder, every open file but these links, and (by
    /// `enter`) most of what it could ask the system for. Who has a terminal open can read what you type, and type
    /// into it for the shell that comes after Chatty. (The caller never returns to what is closed here.)
    fn become_part(kept: &[&Channel], enter: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        // (kept until it is limited: only this process speaks until then, and it has to say why it isn't)
        let mut last_words = std::io::stderr().as_fd().try_clone_to_owned().map(std::fs::File::from).ok();
        let kept = kept.iter().map(|link| link.as_raw_fd()).chain(last_words.as_ref().map(|to| to.as_raw_fd()));
        let limited = limit(&kept.collect::<Vec<_>>(), enter);
        if let (Err(why), Some(to)) = (&limited, &mut last_words) {
            let _ = writeln!(to, "\nchatty: a part of it does not go on: {}", crate::protocol::printable(why, 1000));
        }
        limited
    }

    fn limit(kept: &[libc::c_int], enter: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        sandbox::close_others(kept)?;
        // A session of its own: it has no terminal then, not even by name.
        // SAFETY: takes nothing, and a constant path.
        if unsafe { libc::setsid() < 0 || libc::chdir(c"/".as_ptr()) != 0 } {
            return Err(failed("it can't leave the terminal"));
        }
        crate::hardening::closed_by_starter();
        crate::integrity::launcher_erases();
        crate::hardening::harden_part(enter)
    }

    /// How long Chatty has to end by itself once another part has ended, and to say so.
    const LAST_WORDS: Duration = Duration::from_secs(10);

    struct Children {
        chatty: libc::pid_t,
        others: Vec<(Part, libc::pid_t)>,
        /// The first of the others that did not end as it should: how, and when.
        failed: Option<(Part, i32, Instant)>,
        terminal: Option<Terminal>,
        /// Only for a chat.
        serving: Option<Serving>,
    }

    /// How the terminal was set when Chatty started.
    struct Terminal(libc::termios);

    impl Terminal {
        fn now() -> Option<Terminal> {
            // SAFETY: all zeros is a valid value of this plain struct, and the call fills it in.
            unsafe {
                let mut settings = std::mem::zeroed();
                (libc::tcgetattr(libc::STDIN_FILENO, &mut settings) == 0).then_some(Terminal(settings))
            }
        }

        /// Have it as it was, if the window that had it could not see to that.
        fn give_back(&self) {
            let same = |now: &Terminal| {
                let of = |t: &libc::termios| (t.c_iflag, t.c_oflag, t.c_cflag, t.c_lflag);
                of(&now.0) == of(&self.0)
            };
            // SAFETY: plain numbers, and settings that tcgetattr filled in. (In the background it is another program's.)
            unsafe {
                if Terminal::now().is_none_or(|now| same(&now)) || libc::tcgetpgrp(libc::STDIN_FILENO) != libc::getpgrp() {
                    return;
                }
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &self.0);
            }
            crate::integrity::give_back_terminal();
        }
    }

    /// End a child of ours that was not waited for, so its number is still its own. (One that a debugger has
    /// ends as well, but can't be waited for until that one allows it.)
    fn end(child: libc::pid_t) {
        let asked = Instant::now();
        // SAFETY: plain numbers, and it asks for no status.
        unsafe {
            libc::kill(child, libc::SIGKILL);
            while libc::waitpid(child, null_mut(), libc::WNOHANG) == 0 && asked.elapsed() < Duration::from_secs(2) {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    impl Children {
        /// End them, and wait for that.
        fn kill(&mut self) {
            end(self.chatty);
            self.others.drain(..).for_each(|(_, pid)| end(pid));
        }

        /// See whether one of the others has ended. One that ends because Chatty did is no failure.
        fn look_at_others(&mut self) {
            let failed = &mut self.failed;
            self.others.retain(|&(part, pid)| {
                let mut status = 0;
                // SAFETY: asks about our own child, and writes its status into an integer of ours.
                if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } == 0 {
                    return true;
                }
                let code = if libc::WIFSIGNALED(status) { 128 + libc::WTERMSIG(status) } else { libc::WEXITSTATUS(status) };
                if code != 0 {
                    failed.get_or_insert((part, code, Instant::now()));
                }
                false
            });
        }

        /// Chatty has ended, with `code`. End the rest, and say how all of it ended.
        fn end(mut self, code: i32) -> i32 {
            use crate::integrity::{Finding, DEBUGGED_EXIT, TAMPER_EXIT};
            while crate::integrity::stopping() {
                std::thread::sleep(Duration::from_millis(100)); // another thread ended them, and will end this process
            }
            self.look_at_others(); // (one may have been first)
            self.others.drain(..).for_each(|(_, pid)| end(pid));
            let Some(serving) = &self.serving else { return code };
            serving.end();
            if let Some(terminal) = &self.terminal {
                terminal.give_back();
            }
            let failed = self.failed.map(|(part, how, _)| (part, how));
            if let Some((part, TAMPER_EXIT | DEBUGGED_EXIT)) = failed {
                eprintln!("chatty: {part} was changed or watched by another program, so Chatty stopped.");
                serving.leave_note(Finding::PartStopped(part.to_string()));
            }
            // Only the part with your keys can say so: who gets into another must not have your key erased.
            if code == DEBUGGED_EXIT {
                serving.leave_note(Finding::Debugger(Part::KeyHolder.to_string()));
                if let Some(home) = serving.to_erase() {
                    crate::cli::count_down(&home);
                }
                return TAMPER_EXIT;
            }
            match self.failed {
                Some((_, TAMPER_EXIT | DEBUGGED_EXIT, _)) => TAMPER_EXIT,
                Some((part, failed, _)) => {
                    if let Some(why) = sandbox::overstepped(part, failed - 128) {
                        eprintln!("chatty: {why}");
                    }
                    // (Chatty itself knows whether it ended as it should: the others end right after it.)
                    code
                }
                None => {
                    if let Some(why) = sandbox::overstepped(Part::KeyHolder, code - 128) {
                        eprintln!("chatty: {why}");
                    }
                    code
                }
            }
        }
    }

    /// Wait until Chatty has ended, and pass on what is sent to this process meanwhile.
    fn wait(mut children: Children, signals: &libc::sigset_t) -> Result<i32, String> {
        let chatty = children.chatty;
        loop {
            children.look_at_others();
            if children.serving.as_ref().is_some_and(Serving::is_debugged) {
                end(chatty);
                return Ok(children.end(crate::integrity::DEBUGGED_EXIT));
            }
            let mut status = 0;
            // SAFETY: asks about our own child, and writes its status into an integer of ours.
            match unsafe { libc::waitpid(chatty, &mut status, libc::WNOHANG | libc::WUNTRACED) } {
                0 => {}
                -1 => return Err(format!("it can't wait for Chatty: {}", Error::last_os_error())),
                _ if libc::WIFSTOPPED(status) => {
                    // Whoever waits for this process should see it stop too, as a shell does.
                    // SAFETY: stops this process, until someone has it go on.
                    unsafe { libc::raise(libc::SIGSTOP) };
                    continue;
                }
                _ if libc::WIFSIGNALED(status) => {
                    let failed = children.failed;
                    let code = children.end(128 + libc::WTERMSIG(status));
                    // (as it did, but where this process ended it)
                    return Ok(if failed.is_some() { code } else { end_by(libc::WTERMSIG(status)) });
                }
                _ => return Ok(children.end(libc::WEXITSTATUS(status))),
            }
            let late = children.failed.is_some_and(|(_, _, since)| since.elapsed() > LAST_WORDS);
            let time = libc::timespec { tv_sec: if children.failed.is_some() { 1 } else { 3600 }, tv_nsec: 0 };
            // SAFETY: all zeros is a valid value of this plain struct, and the call fills it in. The child
            // is ours and not waited for yet, so its number is still its own.
            unsafe {
                if late {
                    libc::kill(chatty, libc::SIGKILL);
                }
                let mut sent: libc::siginfo_t = std::mem::zeroed();
                let signal = libc::sigtimedwait(signals, &mut sent, &time);
                // Those of the terminal go to both already.
                let by_a_program = sent.si_code <= 0;
                if signal > 0 && signal != libc::SIGCHLD && by_a_program {
                    libc::kill(chatty, signal);
                }
            }
        }
    }

    /// End as Chatty did, so that who started it sees which signal it was.
    fn end_by(signal: libc::c_int) -> i32 {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: plain numbers, a valid rlimit, and a set of signals that sigemptyset fills in first.
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &none); // nothing of it goes to a file
            libc::signal(signal, libc::SIG_DFL);
            let mut only = std::mem::zeroed();
            libc::sigemptyset(&mut only);
            libc::sigaddset(&mut only, signal);
            libc::raise(signal);
            libc::sigprocmask(libc::SIG_UNBLOCK, &only, null_mut());
        }
        128 + signal
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use crate::console::Kept;
    use crate::hardening::windows as closed;
    use crate::parts::channel::Channel;
    use crate::parts::launcher::picks::own_folders;
    use crate::parts::launcher::starts::Starts;
    use crate::parts::launcher::{dialog, Dialogs, OfWindow, Pids, Serving};
    use crate::parts::start::{self as parts, Ends, Made, Working};
    use crate::parts::window::HUNG;
    use crate::parts::wire::WindowGets;
    use crate::sandbox::windows::{inheritable, one_way, New, UntilItRuns, RULES};
    use crate::sandbox::{Allowed, Part};
    use crate::winapi::*;
    use std::ffi::c_void;
    use std::io::{Error, Read, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::ptr::null_mut;
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
    use windows_sys::Win32::System::Environment::GetCommandLineW;
    use windows_sys::Win32::System::Threading::*;

    /// Has the number of the pipe from the starter. Only Chatty's own word to itself: that Chatty
    /// was closed from the start is asked of Windows.
    const PIPE: &str = "CHATTY_STARTER_PIPE";

    /// Before that number, where the variable was set already when the starter began.
    const AGAIN: &str = "again ";

    static CLOSED_FROM_START: OnceLock<Result<(), String>> = OnceLock::new();

    pub fn closed_from_start() -> Result<(), String> {
        CLOSED_FROM_START.get().cloned().unwrap_or_else(|| Err("nothing closed it".into()))
    }

    /// Whether this process was looked at by [`run`], and is Chatty itself.
    pub fn was_asked() -> bool {
        CLOSED_FROM_START.get().is_some()
    }

    pub fn failed() -> Option<String> {
        CLOSED_FROM_START.get()?.clone().err()
    }

    pub fn run(arguments: &[String]) -> Option<i32> {
        if let Some(asked) = crate::sandbox::windows::asked() {
            return Some(asked.and_then(|(part, links)| parts::work(part, links)).map_or_else(
                |why| {
                    let _ = writeln!(std::io::stderr(), "error: this part of Chatty does not go on: {why}");
                    1
                },
                |()| 0,
            ));
        }
        if crate::integrity::allow_debugging() || crate::cli::for_administrator(arguments) {
            return None;
        }
        // (as it is: what is no text was not set by the starter either)
        let set = std::env::var_os(PIPE).map(|pipe| pipe.to_string_lossy().into_owned());
        std::env::remove_var(PIPE); // not for the programs that Chatty starts
                                    // Whoever starts Chatty can set any variable, to have it do without the starter. Then this process is
                                    // open. It is the starter all the same, but once: if the one it makes is open too, that one says so.
        let open = closed::still_open().is_none_or(|open| open.process);
        let again = set.as_ref().is_some_and(|pipe| pipe.starts_with(AGAIN));
        let begun = match set {
            Some(pipe) if !open => begin(pipe.trim_start_matches(AGAIN)),
            Some(_) if again => Err(format!("the variable {PIPE} was set, or Windows did not close it")),
            set => match start(set.is_some(), None, None, crate::cli::own_window(arguments)) {
                Ok(code) => return Some(code),
                Err(why) => Err(format!("its starter could not make it so ({why})")),
            },
        };
        if begun == Ok(false) && crate::cli::may_chat(arguments) {
            return Some(launch(crate::cli::own_window(arguments)));
        }
        let _ = CLOSED_FROM_START.set(begun.map(drop));
        None
    }

    // --- Chatty's side ---

    /// Hear from the starter, and end when it ends: whoever closes the one means the other.
    /// Says whether this is the key holder of a chat, which has its other parts.
    fn begin(pipe: &str) -> Result<bool, String> {
        let bad = || "its starter said nothing it understands".to_owned();
        let pipe = pipe.parse::<usize>().ok().filter(|&pipe| pipe != 0).ok_or_else(bad)?;
        // SAFETY: the starter put this handle here for us alone, and we close it once. Were it another's,
        // reading would only fail, or take what was meant for that.
        let mut pipe = unsafe { std::fs::File::from_raw_handle(pipe as *mut c_void) };
        parts::only_ours(pipe.as_raw_handle());
        let mut numbers = [[0u8; 8]; 1 + Ends::COUNT];
        pipe.read_exact(numbers.as_flattened_mut()).map_err(|_| bad())?;
        let [token, ends @ ..] = numbers.map(u64::from_le_bytes);
        closed::adopt_token(token as usize);
        let ends = Ends::told(ends);
        let has_parts = ends.is_some();
        if let Some(ends) = ends {
            let (others, window) = ends.others().map_err(|e| format!("its links to its other parts: {e}"))?;
            let has_window = window.is_some();
            crate::parts::give(others, window);
            // Nothing of yours has come here yet. With a window this process has no use for that part of Windows, and does not go on
            // with it.
            if has_window {
                if let Err(why) = crate::sandbox::windows::close_win32k() {
                    let _ =
                        writeln!(std::io::stderr(), "error: Windows does not limit {}, so Chatty does not start: {why}", Part::KeyHolder);
                    std::process::exit(NOT_LIMITED);
                }
            }
        }
        let watch = std::thread::Builder::new().name("chatty-starter".into()).spawn(move || {
            let _ = pipe.read(&mut [0]); // nothing more comes: it returns when the starter has ended
            crate::tor::stop_all();
            std::process::exit(1);
        });
        watch.map(|_| has_parts).map_err(|e| format!("the system refuses it a thread: {e}"))
    }

    /// Be the launcher of a chat: make its other parts, and wait for how it ends. It never goes on in one process. Whether Chatty has
    /// a window of its own is settled here, by how it was started: no part can change it.
    fn launch(window: bool) -> i32 {
        let named = |part| vec![crate::sandbox::windows::name_of(part).unwrap_or("part")];
        let starts = window.then(|| Arc::new(Starts::new(&given_arguments())));
        parts::make(named, window).and_then(|made| start(false, Some(made), starts, false)).unwrap_or_else(|why| {
            let why = format!("Chatty can't start in parts that have limits, so it does not start: {why}");
            let _ = writeln!(std::io::stderr(), "error: {why}"); // (without a terminal, `console` shows it)
            1
        })
    }

    fn given_arguments() -> Vec<std::ffi::OsString> {
        std::env::args_os().skip(1).collect()
    }

    // --- the starter's side, and the launcher's ---

    /// Ctrl-C is for Chatty, which hears it too. When the window closes, stay until Chatty has ended
    /// (Windows ends both if that takes too long): it ends once the starter has.
    unsafe extern "system" fn leave_it_to_chatty(event: u32) -> i32 {
        if event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
        1
    }

    /// Create Chatty, closed, and wait for how it ends. An error: it never ran.
    /// For a chat, `made` are its other parts, which run already (see [`crate::parts`]), and with a window `starts` is for its buttons.
    /// `shows_window`: it is a launcher that will have one.
    fn start(again: bool, made: Option<Made>, starts: Option<Arc<Starts>>, shows_window: bool) -> Result<i32, String> {
        closed::restrict_access();
        closed::protect_threads();
        let failed = |what: &str| format!("{what}: {}", Error::last_os_error());
        let (theirs, ours) = one_way().map_err(|e| format!("a pipe: {e}"))?;
        // SAFETY: our own end, which is given up here to the file that then closes it.
        let mut ours = unsafe { std::fs::File::from_raw_handle(ours.into_raw()) };
        // Chatty gets these handles and no others that this process may have been given.
        let mut handles = Vec::new();
        let mut to_give = |handle: HANDLE| {
            let copy = inheritable(handle);
            let value = copy.0;
            if copy.is_open() {
                handles.push(copy);
            }
            value
        };
        // SAFETY: only asks for the handles this process has.
        let mut standard = unsafe { [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|which| GetStdHandle(which)) };
        // With a window, the key holder says what goes wrong to a pipe of its own: it can't hold up this process, nor speak for it.
        let (words, its) = starts.as_ref().and_then(|_| Kept::pipe()).unzip();
        if starts.is_some() {
            standard[2] = its.as_ref().map_or(null_mut(), |its: &Owned| its.0);
        }
        let standard = standard.map(&mut to_give);
        drop(its);
        let pipe = to_give(theirs.0);
        drop(theirs);
        let (mut others, mut ends) = (None, [null_mut(); Ends::COUNT]);
        if let Some(Made { workers, to_key_holder, to_network, to_files, saves, window, key_holder }) = made {
            ends = key_holder.handles().map(&mut to_give);
            others = Some((workers, to_key_holder, to_network, to_files, saves, window));
        } // (here the key holder's own ends close: while this process held one, nobody would see it end)
        if pipe.is_null() || {
            // (the last ones are for a window)
            let (needed, of_window) = Ends::both(&ends);
            let has_window = others.as_ref().is_some_and(|(.., window)| window.is_some());
            others.is_some() && needed.iter().chain(of_window.iter().filter(|_| has_window)).any(|end| end.is_null())
        } {
            return Err(failed("a pipe for it"));
        }
        let given: Vec<HANDLE> = handles.iter().map(|handle| handle.0).collect();
        // SAFETY: a function of ours that stays where it is.
        unsafe { SetConsoleCtrlHandler(Some(leave_it_to_chatty), 1) };
        std::env::set_var(PIPE, format!("{}{}", if again { AGAIN } else { "" }, pipe as usize));
        // An older Windows may not know all of these rules: Chatty sets them itself, too, and looks whether they hold.
        let program = std::env::current_exe().map_err(|e| format!("its program: {e}"));
        let made = program.and_then(|program| {
            let job = UntilItRuns::new()?;
            // SAFETY: Windows' own copy of the command line, which ends with a zero.
            let line = unsafe {
                let line = GetCommandLineW();
                (0..).map(|at| *line.add(at)).take_while(|&c| c != 0).chain([0]).collect()
            };
            let new = New { program: &program, line, standard, handles: &given, job: job.handle(), worker: None };
            let create = || {
                new.create(Some(RULES)).or_else(|(why, code)| match code {
                    Some(ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED) => new.create(None).map_err(|(why, _)| why),
                    _ => Err(why),
                })
            };
            closed::while_starting(create).map_err(|e| e.to_string())?.map(|made| (made, job))
        });
        std::env::remove_var(PIPE);
        let made = made.and_then(|((process, thread), job)| {
            if shows_window {
                // SAFETY: only asks which process it is.
                dialog::may_come_to_front(unsafe { GetProcessId(process.0) }); // (the launcher then lets the window)
            }
            close_and_run(process, thread, job, &mut ours, ends)
        });
        let made = made.inspect_err(|_| {
            // SAFETY: only takes back the function given above.
            unsafe { SetConsoleCtrlHandler(Some(leave_it_to_chatty), 0) };
        })?;
        drop(handles); // so that whoever reads what Chatty says sees where it ends
        let Some((workers, to_key_holder, to_network, to_files, (keeps, begun), window)) = others else {
            return Ok(ended(&made, INFINITE));
        };
        // From here on, this process does what the others may not.
        let limited = crate::sandbox::enter(Part::Launcher, &Allowed::default());
        // SAFETY: only asks which process it is.
        let pids = Pids { key_holder: unsafe { GetProcessId(made.0) }, network: workers[0].worker.id(), files: workers[1].worker.id() };
        let (window, checks) = window.map(|(window, checks)| (Arc::new(window), checks)).unzip();
        let of_window = window.clone().zip(checks).zip(starts.clone()).map(|((window, checks), starts)| OfWindow {
            window,
            checks,
            dialogs: Dialogs {
                pick: Box::new(dialog::pick),
                confirm: Box::new(|file| dialog::confirm(&file.question())),
                own: own_folders(&given_arguments()),
            },
            start: Box::new(move |asked| starts.answer(asked)),
        });
        let serve = || {
            let serving = Serving::beside(to_key_holder, to_network, Some(to_files), pids, of_window)?;
            serving.save(keeps, begun)?;
            Ok(serving)
        };
        let serving = limited.and_then(|()| serve().map_err(|e: Error| e.to_string())).inspect_err(|_| end(&made))?;
        let beside = window.zip(starts).map(|(window, starts)| Beside { window, starts, words });
        Ok(wait(&made, &workers, &serving, beside))
    }

    /// Wait until `process` has ended, or that long, and say how it did.
    fn ended(process: &Owned, at_most: u32) -> i32 {
        let mut code = 1;
        // SAFETY: our own handle, which may wait and ask.
        unsafe {
            if WaitForSingleObject(process.0, at_most) == WAIT_OBJECT_0 {
                GetExitCodeProcess(process.0, &mut code);
            }
        }
        code as i32
    }

    fn end(process: &Owned) {
        // SAFETY: our own handle, which may do that.
        unsafe { TerminateProcess(process.0, 1) };
    }

    /// How long Chatty has to end by itself once another part has ended, and to say so.
    const LAST_WORDS: Duration = Duration::from_secs(10);

    /// And before it is started again as another program: by then it has locked.
    const LAST_WISHES: Duration = Duration::from_secs(3);
    /// How long the window may take to tell why Chatty ended, before it counts as hanging, and then to be closed.
    const TOLD_WITHIN: Duration = Duration::from_secs(2);
    const READ_WITHIN: u32 = 60 * 60 * 1000;
    /// How the key holder ends if Windows does not limit it.
    const NOT_LIMITED: i32 = 96;

    /// Chatty's own window, and what its buttons start.
    struct Beside {
        window: Arc<Channel>,
        starts: Arc<Starts>,
        /// What the key holder said to nobody.
        words: Option<Kept>,
    }

    /// How often to look, meanwhile, whether Chatty said that a debugger is on it, in milliseconds.
    const LOOK_EVERY: u32 = 500;
    /// How long to wait for the end of a Chatty that a debugger may hold on to, in milliseconds.
    const HELD: u32 = 2_000;

    /// Wait until Chatty and its other parts have ended: one goes with the others. How all of it ended.
    fn wait(chatty: &Owned, workers: &[Working], serving: &Serving, beside: Option<Beside>) -> i32 {
        use crate::integrity::{Finding, DEBUGGED_EXIT, TAMPER_EXIT};
        let all: Vec<HANDLE> = [chatty.0].into_iter().chain(workers.iter().map(|working| working.worker.handle())).collect();
        let restarts = || beside.as_ref().is_some_and(|beside| beside.starts.restarts());
        let mut why = Vec::new(); // said in the terminal, if there is one, and in the window
        let mut until = None; // once another part has ended: only Chatty itself is waited for
        let code = loop {
            if serving.is_debugged() {
                end(chatty);
                ended(chatty, HELD);
                break DEBUGGED_EXIT;
            }
            if until.is_none() && restarts() {
                until = Some(Instant::now() + LAST_WISHES);
            }
            if until.is_some_and(|until| Instant::now() >= until) {
                end(chatty);
                if !restarts() {
                    why.push("a part of Chatty has ended, so all of it has. Open it again to chat.".to_owned());
                }
                break ended(chatty, HELD);
            }
            let these = if until.is_some() { 1 } else { all.len() as u32 };
            // SAFETY: handles of ours that may be waited for, and how many of them.
            match unsafe { WaitForMultipleObjects(these, all.as_ptr(), 0, LOOK_EVERY) } {
                WAIT_TIMEOUT => {}
                WAIT_OBJECT_0 => break ended(chatty, INFINITE),
                _ => until = until.or(Some(Instant::now() + LAST_WORDS)),
            }
        };
        serving.end();
        // (They end by themselves once Chatty has, and else as this process forgets them.)
        let (mut changed, mut hung) = (false, false);
        for Working { part, worker, found } in workers {
            let ended = worker.ended().map(|code| code as i32);
            hung |= *part == Part::Window && ended == Some(HUNG as i32);
            if matches!(ended, Some(TAMPER_EXIT | DEBUGGED_EXIT)) {
                changed = true;
                let found = found.get().map(|found| format!(" ({found})")).unwrap_or_default();
                why.push(format!("{part} was changed or watched by another program{found}, so Chatty stopped."));
                serving.leave_note(Finding::PartStopped(part.to_string()));
            }
        }
        if hung {
            why = vec!["Chatty's window did not answer any more, so Chatty has locked and ended. Open it again to chat.".to_owned()];
        }
        if code == DEBUGGED_EXIT {
            why.push(format!("another program watched {}, so Chatty stopped.", Part::KeyHolder));
        } else if code == NOT_LIMITED {
            why.push(format!("Windows does not limit {}, so Chatty does not start.", Part::KeyHolder));
        } else if beside.is_some() && code != 0 && why.is_empty() && !restarts() {
            why.push("Chatty has ended because of an error. Open it again to chat.".to_owned());
        }
        // (Only the part with your keys is believed that a debugger was there: whoever is in another could say so, too.)
        if code == DEBUGGED_EXIT {
            serving.leave_note(Finding::Debugger(Part::KeyHolder.to_string()));
            if let Some(home) = serving.to_erase() {
                crate::cli::count_down(&home); // (in a window of its own, which goes on after this process)
            }
        }
        if let Some(beside) = &beside {
            return leave(beside, workers, &why, code);
        }
        why.iter().for_each(|why| eprintln!("chatty: {why}"));
        if code == DEBUGGED_EXIT {
            return TAMPER_EXIT;
        }
        if changed {
            TAMPER_EXIT
        } else {
            code // (Chatty itself knows whether it ended as it should)
        }
    }

    /// The chat has ended: go on as another program, if that was asked for, or tell the person `why` it ended, in the window if that still
    /// answers. (Without a reason the window just goes, with this process.) How this process ends: with an error only if the person was
    /// not told, as `console` shows then what was said.
    fn leave(beside: &Beside, workers: &[Working], why: &[String], code: i32) -> i32 {
        let window = workers.iter().find(|working| working.part == Part::Window).map(|working| &working.worker);
        if beside.starts.restarts() {
            // All of this one is gone before the next begins. It has nothing left to do: Chatty itself has ended.
            for Working { worker, .. } in workers {
                worker.end(0);
                worker.has_ended_within(HELD);
            }
            if let Err(e) = beside.starts.go_on(&given_arguments()) {
                eprintln!("chatty: Chatty's program is in another place now, but it can't be started: {e}. Open Chatty again.");
                return 1;
            }
            return 0;
        }
        // What is written here comes last: the window comes first, and nothing that is said there waits for this.
        let say = || {
            let words = beside.words.as_ref().map(|words| crate::console::last_lines(&words.said())).unwrap_or_default();
            let mut errors = std::io::stderr();
            for why in why {
                let _ = writeln!(errors, "chatty: {why}");
            }
            for line in words.lines() {
                let _ = writeln!(errors, "{} said: {line}", Part::KeyHolder);
            }
        };
        if why.is_empty() {
            say();
            return code;
        }
        let why = &capital(&why.join(" "));
        let tells = || {
            beside.window.wait_at_most(TOLD_WITHIN)?;
            beside.window.send(&WindowGets::Over { why: why.clone() }, None)
        };
        match window.filter(|window| window.ended().is_none()) {
            Some(window) if tells().is_ok() => {
                window.has_ended_within(READ_WITHIN);
                say();
                0
            }
            _ => {
                say();
                code.max(1)
            }
        }
    }

    fn capital(text: &str) -> String {
        let mut letters = text.chars();
        letters.next().map(|first| first.to_uppercase().chain(letters).collect()).unwrap_or_default()
    }

    /// Close Chatty's token, give up what we may do to it, and let it run: what is left can only wait
    /// for it. If any of that fails, it ends without having run.
    fn close_and_run(
        process: Owned,
        thread: Owned,
        job: UntilItRuns,
        pipe: &mut impl Write,
        ends: [HANDLE; Ends::COUNT],
    ) -> Result<Owned, String> {
        let closed = closed::close_token_of(process.0).and_then(|token| {
            let numbers = [token].into_iter().chain(ends.map(|end| end as usize));
            let numbers: Vec<u8> = numbers.flat_map(|number| (number as u64).to_le_bytes()).collect();
            pipe.write_all(&numbers).map_err(|e| format!("telling it: {e}"))?;
            let mut weak = null_mut();
            let may = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;
            // SAFETY: a weaker copy of our own handle, or none.
            let copied = unsafe { DuplicateHandle(GetCurrentProcess(), process.0, GetCurrentProcess(), &mut weak, may, 0, 0) };
            (copied != 0).then_some(Owned(weak)).ok_or_else(|| format!("a weaker handle: {}", Error::last_os_error()))
        });
        let weak = closed.inspect_err(|_| {
            // SAFETY: it never ran.
            unsafe { TerminateProcess(process.0, 1) };
        })?;
        drop(process); // the strong handle, before Chatty has any secret
                       // SAFETY: our own handle to its first thread, halted since it was made.
        if unsafe { ResumeThread(thread.0) } == u32::MAX {
            let why = format!("letting it run: {}", Error::last_os_error());
            // SAFETY: it never ran.
            unsafe { TerminateProcess(weak.0, 1) };
            return Err(why);
        }
        job.it_runs()?; // it hears by itself, from the pipe, when this process ends
        Ok(weak)
    }
}
