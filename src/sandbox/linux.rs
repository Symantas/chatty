// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The limits of each part on Linux. See the parent module for what they are for.
#![allow(unsafe_code)]

mod calls;
mod files;
#[cfg(test)]
mod tests;

use std::ffi::{c_int, c_ulong, c_void};
use std::io::Error;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use super::{Allowed, Part, State, PARTS};
use crate::integrity::proc;

/// What nobody passes in a call that takes five numbers.
const NONE: c_ulong = 0;

/// How many filters for system calls this process has, all of them Chatty's own. 0: none, or there was
/// another before.
static OURS: AtomicU32 = AtomicU32::new(0);

/// The value of `field` in the text of a /proc status file.
fn field<'a>(status: &'a str, field: &str) -> Option<&'a str> {
    Some(status.lines().find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))?.trim())
}

/// Whether the filters that a process has, going by its /proc/self/status, are only those of [`enter`].
/// Another one could answer Chatty's questions in the system's place.
pub(crate) fn only_our_filters(status: &str) -> bool {
    let ours = OURS.load(Ordering::SeqCst);
    // (before Linux 5.9 it doesn't say how many)
    ours > 0 && field(status, "Seccomp_filters").is_none_or(|count| count == ours.to_string())
}

/// How many filters the process had that all parts of this chat come from, plus one. 0: nobody counted, or could.
static BEFORE: AtomicU32 = AtomicU32::new(0);

/// How many filters for system calls a process has. (Before Linux 5.9 it doesn't say.)
fn filters(status: &str) -> Option<u32> {
    field(status, "Seccomp_filters")?.parse().ok()
}

/// Before the parts of a chat are made: count what limits them already, so that it isn't taken for Chatty's.
pub fn count_filters() {
    let count = proc::read("/proc/self/status").ok().and_then(|status| filters(&status));
    BEFORE.store(count.map_or(0, |count| count.saturating_add(1)), Ordering::SeqCst);
}

pub fn enter(part: Part, allowed: &Allowed) -> Result<(), String> {
    let before = proc::read("/proc/self/status").map_err(|e| format!("Chatty can't tell which limits it has: {e}"))?;
    let only_ours = field(&before, "Seccomp") == Some("0") || only_our_filters(&before);
    let no_way_back = |e: Error| format!("it doesn't rule out more rights later (no_new_privs): {e}");
    // SAFETY: plain numbers.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as c_ulong, NONE, NONE, NONE) } != 0 {
        return Err(no_way_back(Error::last_os_error()));
    }
    // (asked here, as nobody can later)
    let landlock = files::version().is_ok();
    if part != Part::Launcher {
        files::limit(part, allowed)?;
    }
    tell_what_ends_it(part)?;
    let filter = calls::filter(part, std::process::id(), landlock);
    let length = u16::try_from(filter.len()).map_err(|_| "its list of system calls is too long".to_owned())?;
    let program = libc::sock_fprog { len: length, filter: filter.as_ptr().cast_mut() };
    // For all threads at once, or none.
    // SAFETY: `program` and the filter it points to outlive the call, which only reads them.
    let left_out = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_TSYNC,
            &program as *const _ as *const c_void,
        )
    };
    match left_out {
        0 => {}
        -1 => return Err(format!("it takes no list of system calls (seccomp): {}", Error::last_os_error())),
        thread => return Err(format!("thread {thread} doesn't take the list of system calls")),
    }
    if only_ours {
        OURS.fetch_add(1, Ordering::SeqCst);
    }
    limited("/proc/self", filters(&before)).map_err(|why| format!("although it said so, {why}"))
}

/// Whether a thread is ending, going by its /proc/<pid>/task/<tid>/stat: it runs none of its own code any more.
fn is_ending(stat: &str) -> bool {
    /// From the kernel's include/linux/sched.h. It is set for good, before anything of the thread is let go.
    const PF_EXITING: u32 = 0x4;
    // (its name, in brackets, may hold anything)
    let Some((_, rest)) = stat.rsplit_once(')') else { return false };
    let mut fields = rest.split_ascii_whitespace();
    let state = fields.next();
    matches!(state, Some("Z" | "X")) || fields.nth(5).and_then(|flags| flags.parse().ok()).is_some_and(|flags: u32| flags & PF_EXITING != 0)
}

/// Whether nothing is in /proc for a thread any more, going by the error.
fn has_ended(error: &Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
}

/// Whether the system says that every thread of the process in `folder` (of /proc) has the limits, on top of `before`
/// filters that others gave it.
fn limited(folder: &str, before: Option<u32>) -> Result<(), String> {
    let threads = proc::list(format!("{folder}/task")).map_err(|e| format!("its threads can't be listed ({e})"))?;
    let mut seen = 0;
    for thread in threads {
        let status = match proc::read(format!("{folder}/task/{thread}/status")) {
            Ok(status) => status,
            Err(e) if has_ended(&e) => continue,
            Err(e) => return Err(format!("thread {thread} can't be looked at ({e})")),
        };
        let one_more = before.zip(filters(&status)).is_none_or(|(before, now)| now > before);
        if field(&status, "Seccomp") != Some("2") || field(&status, "NoNewPrivs") != Some("1") || !one_more {
            // One that was ending already is left out when all get the limits, and is listed for a moment more.
            match proc::read(format!("{folder}/task/{thread}/stat")) {
                Ok(stat) if !is_ending(&stat) => return Err(format!("thread {thread} has no limits")),
                Err(e) if !has_ended(&e) => {
                    return Err(format!("thread {thread} has no limits, and can't be looked at ({e})"));
                }
                _ => continue,
            }
        }
        seen += 1;
    }
    (seen > 0).then_some(()).ok_or_else(|| "it doesn't run".into())
}

/// Whether this kernel can limit which files a part opens, or why not.
pub fn limits_files() -> Result<(), String> {
    files::version().map(drop)
}

/// The other parts of this Chatty, as far as they are known.
fn others() -> Vec<u32> {
    let parts = PARTS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    parts.iter().map(|&(_, pid)| pid).filter(|&pid| pid != std::process::id()).collect()
}

pub fn state(parts: &[(Part, u32)]) -> State {
    let before = BEFORE.load(Ordering::SeqCst).checked_sub(1);
    for part in [Part::Launcher, Part::KeyHolder, Part::Network, Part::Files] {
        let Some((_, pid)) = parts.iter().find(|(known, _)| *known == part) else {
            return State::Open(format!("{part} is not a process of its own"));
        };
        if let Err(why) = limited(&format!("/proc/{pid}"), before) {
            return State::Open(format!("{part} is not limited: {why}"));
        }
    }
    limits_files().map_or_else(State::NotHere, |()| State::Limited)
}

/// Close what this process was given open, but for `keep` and what it needs to look after itself. The input
/// and the outputs, unless they are kept, lead nowhere from then on: whoever has a terminal open can type into it.
///
/// Only for a part that has just begun, before it opens anything: what it opened itself would go as well.
pub fn close_others(keep: &[c_int]) -> Result<(), String> {
    let failed = |what: &str| format!("{what}: {}", Error::last_os_error());
    let kept = |fd: c_int| keep.contains(&fd);
    let mut others: Vec<c_int> = keep.iter().copied().chain(proc::root()).filter(|&fd| fd > 2).collect();
    others.sort_unstable();
    others.dedup();
    // SAFETY: a text that ends with a zero, and plain numbers. By its contract, nothing in this process
    // uses what is closed here.
    unsafe {
        let nowhere = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if nowhere < 0 {
            return Err(failed("/dev/null can't be opened"));
        }
        for standard in 0..=2 {
            if nowhere != standard && !kept(standard) && libc::dup3(nowhere, standard, 0) < 0 {
                return Err(failed("what it was given can't be closed"));
            }
        }
        let mut from = 3;
        for fd in others.into_iter().chain([c_int::MAX]) {
            if fd > from && libc::syscall(libc::SYS_close_range, from, fd - 1, 0u32) != 0 {
                if Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
                    return Err(failed("what it was given can't be closed"));
                }
                // Before Linux 5.9: one by one, those that are there. (Not up to the limit: one opened before that
                // was lowered has a higher number.)
                let open = proc::list("/proc/self/fd").map_err(|e| format!("it can't tell what it was given: {e}"))?;
                for one in open.iter().filter_map(|number| number.parse().ok()).filter(|one| (from..fd).contains(one)) {
                    libc::close(one);
                }
            }
            from = fd.saturating_add(1);
        }
    }
    Ok(())
}

/// Which part this is, for what is said when it ends: its place in WORDS.
static THIS: AtomicU8 = AtomicU8::new(0);
const WORDS: [&str; 4] = ["the part that starts programs", "the part with your keys", "the network part", "the part that handles files"];

/// Have a forbidden call say so before it ends the process.
fn tell_what_ends_it(part: Part) -> Result<(), String> {
    THIS.store(part as u8, Ordering::SeqCst);
    // SAFETY: a valid sigaction, whose handler only makes system calls on memory of its own. After the first
    // time the signal does what it always does: end the process.
    let set = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = forbidden as extern "C" fn(c_int, *const libc::siginfo_t, *mut c_void) as usize;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_RESETHAND | libc::SA_NODEFER;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGSYS, &action, std::ptr::null_mut())
    };
    (set == 0).then_some(()).ok_or_else(|| format!("nobody would say what ends it: {}", Error::last_os_error()))
}

extern "C" fn forbidden(_: c_int, about: *const libc::siginfo_t, _: *mut c_void) {
    /// Where the number of the call is in what the kernel says about this signal (`si_syscall`).
    const CALL: usize = 24;
    let mut text = [0u8; 256];
    let mut length = 0;
    let mut say = |bytes: &[u8]| {
        for &byte in bytes {
            if let Some(place) = text.get_mut(length) {
                *place = byte;
                length += 1;
            }
        }
    };
    // SAFETY: the kernel gives a whole siginfo_t to the handler, where the number is 4 bytes, aligned.
    let mut call = unsafe { about.cast::<u8>().add(CALL).cast::<u32>().read() };
    let mut digits = [0u8; 10];
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (call % 10) as u8;
        call /= 10;
        if call == 0 || at == 0 {
            break;
        }
    }
    say(b"\r\nerror: ");
    say(WORDS.get(usize::from(THIS.load(Ordering::SeqCst))).copied().unwrap_or("a part of Chatty").as_bytes());
    say(b" asked the system for something that it never needs (system call ");
    say(&digits[at..]);
    say(b"), so it was ended.\r\n");
    // SAFETY: writes from memory of our own, and sends this process a signal that ends it now.
    unsafe {
        libc::write(2, text.as_ptr().cast(), length);
        libc::syscall(libc::SYS_tgkill, libc::getpid(), libc::gettid(), libc::SIGSYS);
    }
}
