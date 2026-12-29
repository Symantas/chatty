// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Which files a part may reach (Landlock).
//!
//! Landlock limits a thread, and those that it starts later. The key holder has threads already when it
//! enters: so each is asked, by a signal, to limit itself, and shows that it did ([`limit`]). It ends once
//! no thread is left that didn't: from then on every new one comes from one that did.

use std::ffi::{c_int, c_ulong, c_void};
use std::io::Error;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::super::{Allowed, Part};
use crate::integrity::proc;

// What may be done with files (linux/landlock.h). Each version of Landlock knows the ones up to a point.
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_DIR: u64 = 1 << 4;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_DIR: u64 = 1 << 7;
const MAKE_REG: u64 = 1 << 8;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;

const READ: u64 = READ_FILE | READ_DIR;
/// All that Chatty does with its own files. No program there runs, and no device or socket is made.
const KEEP: u64 = READ | WRITE_FILE | TRUNCATE | REMOVE_FILE | REMOVE_DIR | MAKE_REG | MAKE_DIR | REFER;

/// All rights that Landlock of this version can take away.
fn all(version: c_int) -> u64 {
    match version {
        ..=1 => REFER - 1,
        2 => TRUNCATE - 1,
        3 | 4 => IOCTL_DEV - 1,
        _ => (IOCTL_DEV << 1) - 1,
    }
}

const BIND_AND_CONNECT: u64 = 0b11;
const ABSTRACT_SOCKETS: u64 = 1;

#[repr(C)]
struct Rules {
    files: u64,
    network: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct Rule {
    rights: u64,
    beneath: c_int,
}

/// The version of Landlock that this kernel has, or why it has none. (Asked once: later the filter refuses it.)
pub fn version() -> Result<c_int, String> {
    static VERSION: OnceLock<Result<c_int, String>> = OnceLock::new();
    let ask = || {
        // SAFETY: with this flag (LANDLOCK_CREATE_RULESET_VERSION) it takes no pointer, and only answers.
        let version = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<c_void>(), 0usize, 1u32) };
        if version > 0 {
            return Ok(version as c_int);
        }
        let error = Error::last_os_error();
        Err(match error.raw_os_error() {
            Some(libc::ENOSYS) => "this Linux can't limit which files a program opens (Landlock): only 5.13 and later can".into(),
            Some(libc::EOPNOTSUPP) => "Landlock, which limits the files a program opens, is turned off in this Linux".into(),
            _ => format!("this Linux doesn't limit which files Chatty opens (Landlock: {error})"),
        })
    };
    VERSION.get_or_init(ask).clone()
}

/// What stays open for as long as this process runs. The folders of /proc are made anew when the system is
/// short of memory, unless they are in use, and a rule is about the one that there was.
static IN_USE: Mutex<Vec<OwnedFd>> = Mutex::new(Vec::new());

/// Take away all files but those that `part` needs, from every thread. An error also if Landlock is there and fails.
pub fn limit(part: Part, allowed: &Allowed) -> Result<(), String> {
    let Ok(version) = version() else { return Ok(()) };
    let rules = Rules {
        files: all(version),
        network: if version >= 4 { BIND_AND_CONNECT } else { 0 },
        scoped: if version >= 6 { ABSTRACT_SOCKETS } else { 0 },
    };
    // (an older one takes the longer list too, if what it doesn't know in it is zero)
    // SAFETY: `rules` is of the size given and outlives the call.
    let made = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &rules, size_of::<Rules>(), 0u32) };
    if made < 0 {
        return Err(format!("Landlock makes no rules: {}", Error::last_os_error()));
    }
    // SAFETY: a descriptor that was just made, and is nobody else's.
    let ruleset = unsafe { OwnedFd::from_raw_fd(made as c_int) };
    let mut in_use = Vec::new();
    for (path, rights, needed) in list(part, allowed)? {
        let file = match proc::by_name(&path, libc::O_PATH) {
            Ok(file) => file,
            Err(e) if needed => return Err(format!("{} can't be opened: {e}", path.display())),
            Err(_) => continue,
        };
        let kind = file.metadata().map_err(|e| format!("{}: {e}", path.display()))?.file_type();
        let mut rights = rights & all(version);
        if !kind.is_dir() {
            rights &= READ_FILE | WRITE_FILE | TRUNCATE | IOCTL_DEV;
        }
        if !kind.is_dir() && !kind.is_char_device() {
            rights &= !IOCTL_DEV;
        }
        let rule = Rule { rights, beneath: file.as_raw_fd() };
        // SAFETY: `rule` is what type 1 (LANDLOCK_RULE_PATH_BENEATH) takes, and outlives the call.
        if unsafe { libc::syscall(libc::SYS_landlock_add_rule, ruleset.as_raw_fd(), 1u32, &rule, 0u32) } != 0 {
            return Err(format!("Landlock takes no rule for {}: {}", path.display(), Error::last_os_error()));
        }
        if path.starts_with("/proc") {
            in_use.push(file.into());
        }
    }
    IN_USE.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).append(&mut in_use);
    every_thread(ruleset.as_raw_fd())
}

/// The files that `part` needs, what it may do with them, and whether it can't go on without.
fn list(part: Part, allowed: &Allowed) -> Result<Vec<(PathBuf, u64, bool)>, String> {
    // Its own code, which it goes on comparing with its files (see `integrity`), and what root wrote down about it.
    let mut list = vec![(PathBuf::from("/proc/self"), READ, true)];
    let maps = proc::read("/proc/self/maps").map_err(|e| format!("Chatty can't list its own code: {e}"))?;
    let mut code: Vec<PathBuf> = crate::integrity::parse_maps(&maps)
        .into_iter()
        .filter(|m| m.perms.contains('x') && m.path.starts_with('/'))
        .map(|m| m.path.into())
        .collect();
    code.dedup();
    if let Ok(own) = proc::read_link("/proc/self/exe") {
        list.push((crate::lockdown::sums::place(&own), READ_FILE, false));
    }
    list.extend(code.into_iter().map(|file| (file, READ_FILE, false)));
    match part {
        Part::Launcher => return Err("it starts programs, which have their own files".into()),
        Part::Network => {}
        Part::Window => return Err("there is none here".into()),
        Part::Files => {
            let downloads = allowed.downloads.clone().ok_or("nobody said where received files go")?;
            holds_nothing_that_runs(&downloads)?;
            if allowed.home.as_ref().is_some_and(|home| real(home).starts_with(real(&downloads))) {
                return Err(format!(
                    "your Chatty folder is in {}, where received files go: choose another folder for one of them",
                    downloads.display()
                ));
            }
            list.push((downloads, KEEP, true));
        }
        Part::KeyHolder => {
            let home = allowed.home.clone().ok_or("nobody said where Chatty's home is")?;
            holds_nothing_that_runs(&home)?;
            list.push((home, KEEP, true));
            // The window, the time where you are, and the devices of this computer.
            list.push(("/dev/tty".into(), READ_FILE | WRITE_FILE | IOCTL_DEV, false));
            for file in ["/etc/localtime", "/etc/timezone", "/usr/share/zoneinfo", "/sys", "/proc/sys/fs"] {
                list.push((file.into(), READ, false));
            }
            // Whether the other parts are limited, too.
            list.extend(super::others().into_iter().map(|pid| (format!("/proc/{pid}").into(), READ, false)));
        }
    }
    Ok(list)
}

/// Where `path` really is, as far as it is there.
fn real(path: &Path) -> PathBuf {
    path.canonicalize().or_else(|_| std::path::absolute(path)).unwrap_or_else(|_| path.to_owned())
}

/// A part may write anywhere in `folder`. So nothing may be in there that the launcher starts, or that you do:
/// it would run without the part's limits.
fn holds_nothing_that_runs(folder: &Path) -> Result<(), String> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let variable = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from);
    let programs = std::env::split_paths(&path).map(|entry| if entry.as_os_str().is_empty() { ".".into() } else { entry });
    let own = [std::env::current_exe().ok(), variable("CHATTY_TOR"), variable("HOME"), crate::install::data().map(|data| data.join("tor"))];
    let inside = real(folder);
    match own.into_iter().flatten().chain(programs).find(|path| real(path).starts_with(&inside)) {
        None => Ok(()),
        Some(path) => Err(format!(
            "{} is a folder that Chatty may write to, and {} is in it, from where programs start. Choose another folder for Chatty",
            folder.display(),
            path.display()
        )),
    }
}

/// How long a thread may take to limit itself. Each only has to be woken.
const PATIENCE: Duration = Duration::from_secs(5);

/// The rules, while the threads are asked. -1: nobody is.
static RULESET: AtomicI32 = AtomicI32::new(-1);
/// What the thread asked last says: WAITING, 0 (it is limited), or the number of an error.
static SAYS: AtomicI32 = AtomicI32::new(0);
const WAITING: i32 = -1;
/// It took the rules, and can still open what they forbid.
const STILL_OPEN: i32 = -2;

/// Limit the thread that this runs in: 0, or what went wrong. It only makes system calls, so a signal's
/// handler may run it.
fn this_thread(ruleset: c_int) -> i32 {
    const NONE: c_ulong = 0;
    // SAFETY: plain numbers, and one text that ends with a zero. What is opened is closed again, once.
    unsafe {
        let error = || *libc::__errno_location();
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as c_ulong, NONE, NONE, NONE) != 0 {
            return error();
        }
        if libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0u32) != 0 {
            return error();
        }
        // Not what the call said, but what the system does.
        match libc::open(c"/".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) {
            -1 if error() == libc::EACCES => 0,
            -1 => error(),
            open => {
                libc::close(open);
                STILL_OPEN
            }
        }
    }
}

extern "C" fn asked(_: c_int) {
    // SAFETY: the calling thread's own error number. Whatever it was doing must find it as it was.
    unsafe {
        let before = *libc::__errno_location();
        let ruleset = RULESET.load(Ordering::SeqCst);
        if ruleset >= 0 && SAYS.load(Ordering::SeqCst) == WAITING {
            SAYS.store(this_thread(ruleset), Ordering::SeqCst);
        }
        *libc::__errno_location() = before;
    }
}

fn every_thread(ruleset: c_int) -> Result<(), String> {
    let judge = |said| match said {
        0 => Ok(()),
        STILL_OPEN => Err("a thread took Landlock's rules, and can still open other files".to_owned()),
        error => Err(format!("a thread doesn't take Landlock's rules: {}", Error::from_raw_os_error(error))),
    };
    let signal = libc::SIGRTMIN() + 6; // (the C library keeps the first few for itself)
                                       // SAFETY: a valid sigaction, whose handler only makes system calls and uses atomic numbers. What was
                                       // there before is put back at the end.
    let before = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = asked as extern "C" fn(c_int) as usize;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        let mut before = std::mem::zeroed();
        if libc::sigaction(signal, &action, &mut before) != 0 {
            return Err(format!("its threads can't be asked: {}", Error::last_os_error()));
        }
        before
    };
    RULESET.store(ruleset, Ordering::SeqCst);
    let result = others_then_this(ruleset, signal, judge);
    RULESET.store(-1, Ordering::SeqCst);
    // SAFETY: as it was before.
    unsafe { libc::sigaction(signal, &before, std::ptr::null_mut()) };
    result
}

fn others_then_this(ruleset: c_int, signal: c_int, judge: impl Fn(i32) -> Result<(), String>) -> Result<(), String> {
    // SAFETY: takes nothing, and only answers.
    let (process, own) = unsafe { (libc::getpid(), libc::gettid()) };
    judge(this_thread(ruleset))?;
    let mut done = vec![own];
    loop {
        let threads = proc::list("/proc/self/task").map_err(|e| format!("Chatty can't list its threads: {e}"))?;
        let left: Vec<libc::pid_t> = threads.iter().filter_map(|name| name.parse().ok()).filter(|thread| !done.contains(thread)).collect();
        if left.is_empty() {
            return Ok(());
        }
        for thread in left {
            SAYS.store(WAITING, Ordering::SeqCst);
            // SAFETY: plain numbers, for a thread of this process or none. The handler for the signal is there.
            let sent = unsafe { libc::syscall(libc::SYS_tgkill, process, thread, signal) } == 0;
            let asked_at = Instant::now();
            // (one that ends meanwhile needs no limits)
            let there = || Path::new(&format!("/proc/self/task/{thread}")).exists();
            while sent && SAYS.load(Ordering::SeqCst) == WAITING && there() {
                if asked_at.elapsed() > PATIENCE {
                    return Err("one of its threads doesn't answer".into());
                }
                std::thread::sleep(Duration::from_micros(50));
            }
            match SAYS.load(Ordering::SeqCst) {
                WAITING if !sent && there() => return Err("one of its threads can't be asked".into()),
                WAITING => {}
                said => judge(said)?,
            }
            done.push(thread);
        }
    }
}
