// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Reading /proc so that a look that saw nothing can't pass for one that found nothing.
//!
//! Another program of yours can lower how many files Chatty may open (`prlimit`), and whoever
//! starts Chatty chooses what it finds at /proc. So every read of the watchdog's goes through
//! here, and what it could not read, though it should have, is kept for [`unseen`].

use super::lock;
use std::ffi::{CStr, CString, OsString};
use std::fs::File;
use std::io::{Error, ErrorKind, Read, Result};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long one look tries again in all, where the system may only be short of something for a moment.
const TRY_FOR: Duration = Duration::from_secs(1);

/// What this look could not read. More than the first would say nothing new.
static UNSEEN: Mutex<Option<String>> = Mutex::new(None);

/// The limits that Chatty had when the watch began: open files, and memory locked in RAM.
static LIMITS: Mutex<Option<[libc::rlim_t; 2]>> = Mutex::new(None);

/// The text of a file in /proc.
pub fn read(path: impl AsRef<Path>) -> Result<String> {
    let path = path.as_ref();
    noted(path, || {
        let mut file = open(path, libc::O_RDONLY)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned()) // (a path in it may be any bytes)
    })
}

/// The names in a folder of /proc.
pub fn list(path: impl AsRef<Path>) -> Result<Vec<String>> {
    let path = path.as_ref();
    noted(path, || names(open(path, libc::O_RDONLY | libc::O_DIRECTORY)?))
}

/// Where a link in /proc leads. One like /proc/self/exe is not followed, only asked.
#[allow(unsafe_code)]
pub fn read_link(path: impl AsRef<Path>) -> Result<PathBuf> {
    let link = open(path.as_ref(), libc::O_PATH | libc::O_NOFOLLOW)?;
    let mut leads_to = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: the empty name means the link that is open here; the call writes at most the length given.
    let length = unsafe { libc::readlinkat(link.as_raw_fd(), c"".as_ptr(), leads_to.as_mut_ptr().cast(), leads_to.len()) };
    leads_to.truncate(usize::try_from(length).map_err(|_| Error::last_os_error())?);
    Ok(OsString::from_vec(leads_to).into())
}

/// Whose a file in /proc is, and which: for a link, the link itself.
pub fn metadata(path: impl AsRef<Path>) -> Result<std::fs::Metadata> {
    open(path.as_ref(), libc::O_PATH | libc::O_NOFOLLOW)?.metadata()
}

/// The system refused to say whether something is mounted over what Chatty reads in /proc.
static CANT_TELL: AtomicBool = AtomicBool::new(false);

/// Whether what Chatty read in /proc so far is sure to be /proc's own.
pub fn sure() -> bool {
    !CANT_TELL.load(Ordering::SeqCst)
}

/// The folder /proc, once it was used.
static ROOT: OnceLock<File> = OnceLock::new();

/// The number under which the folder /proc is open, if it is.
pub fn root() -> Option<libc::c_int> {
    ROOT.get().map(AsRawFd::as_raw_fd)
}

/// Open what is in /proc, and nothing that someone put in its place there: whoever made the part of
/// the system that Chatty runs in can mount anything over any of it, also other files of /proc.
#[allow(unsafe_code)]
pub fn open(path: &Path, flags: libc::c_int) -> Result<File> {
    // (The one in the C library's bindings can't be made: it may grow.)
    #[repr(C)]
    struct How {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let instead = || Error::new(ErrorKind::InvalidData, "something else is in its place");
    let root = match ROOT.get() {
        Some(root) => root,
        None => {
            let root = by_name(Path::new("/proc"), libc::O_PATH | libc::O_DIRECTORY)?;
            // 1 is the number of the folder /proc itself, and of no other in it.
            if !in_proc(&root)? || std::os::unix::fs::MetadataExt::ino(&root.metadata()?) != 1 {
                return Err(instead());
            }
            ROOT.get_or_init(|| root)
        }
    };
    let inside = path.strip_prefix("/proc").map_err(|_| Error::from(ErrorKind::InvalidInput))?;
    let inside = if inside.as_os_str().is_empty() { Path::new(".") } else { inside };
    let name = CString::new(inside.as_os_str().as_bytes())?;
    let how = How { flags: (flags | libc::O_CLOEXEC) as u64, mode: 0, resolve: libc::RESOLVE_NO_XDEV };
    // SAFETY: `name` ends in a zero byte, and `how` is of the size given; both outlive the call.
    let opened = unsafe { libc::syscall(libc::SYS_openat2, root.as_raw_fd(), name.as_ptr(), &how, size_of::<How>()) };
    if opened >= 0 {
        // SAFETY: a file that was just opened, and is nobody else's.
        return Ok(unsafe { File::from_raw_fd(opened as libc::c_int) });
    }
    let error = Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EXDEV) => Err(instead()),
        // Before Linux 5.6, or where a container's filter does not know the call: then only what kind of file it is can be told.
        // Whoever started Chatty can have the call refused, too: so `namespace_risk` asks you then.
        Some(libc::ENOSYS | libc::EPERM) => {
            CANT_TELL.store(true, Ordering::SeqCst);
            let file = by_name(path, flags)?;
            if of_this_process(path) && !in_proc(&file)? {
                return Err(instead());
            }
            Ok(file)
        }
        _ => Err(error),
    }
}

/// Open a file by its path, whatever is there. (Not by the standard library: with musl it leaves out `O_PATH`.)
#[allow(unsafe_code)]
pub(crate) fn by_name(path: &Path, flags: libc::c_int) -> Result<File> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `name` ends in a zero byte, and outlives the call.
    let opened = unsafe { libc::open(name.as_ptr(), flags | libc::O_CLOEXEC) };
    if opened < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: a file that was just opened, and is nobody else's.
    Ok(unsafe { File::from_raw_fd(opened) })
}

/// The names in an open folder.
#[allow(unsafe_code)]
fn names(folder: File) -> Result<Vec<String>> {
    let mut names = Vec::new();
    // SAFETY: the open folder becomes the stream's, which is closed once, at the end. Each entry is read before
    // the next is asked for, which is as long as it lasts, and its name ends in a zero byte.
    unsafe {
        let stream = libc::fdopendir(folder.as_raw_fd());
        if stream.is_null() {
            return Err(Error::last_os_error());
        }
        let _ = folder.into_raw_fd();
        let end = loop {
            *libc::__errno_location() = 0;
            let entry = libc::readdir(stream);
            if entry.is_null() {
                break Error::last_os_error();
            }
            let name = CStr::from_ptr((*entry).d_name.as_ptr()).to_string_lossy();
            if name != "." && name != ".." {
                names.push(name.into_owned());
            }
        };
        libc::closedir(stream);
        match end.raw_os_error() {
            Some(0) => Ok(names),
            _ => Err(end),
        }
    }
}

/// Do `read`, again if it may work a moment later, and keep it for [`unseen`] if it still fails and should not.
fn noted<T>(path: &Path, read: impl Fn() -> Result<T>) -> Result<T> {
    let started = Instant::now();
    loop {
        let error = match read() {
            Err(error) if !ordinary(path, &error) => error,
            result => return result,
        };
        let short = matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::EINTR | libc::EAGAIN));
        if !short || started.elapsed() >= TRY_FOR || lock(&UNSEEN).is_some() {
            lock(&UNSEEN).get_or_insert_with(|| format!("{} cannot be read ({error})", path.display()));
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Keep for [`unseen`] what else could not be looked at.
pub fn blind(why: String) {
    lock(&UNSEEN).get_or_insert(why);
}

fn of_this_process(path: &Path) -> bool {
    path.starts_with("/proc/self") || path.starts_with(format!("/proc/{}", std::process::id()))
}

/// Whether an error says nothing about Chatty's sight: other programs end, or are closed to it, and so do its own
/// threads end. A kernel may have no modules.
fn ordinary(path: &Path, error: &Error) -> bool {
    let gone = error.kind() == ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH);
    if of_this_process(path) {
        return gone && path.components().any(|part| part.as_os_str() == "task") && !path.ends_with("task");
    }
    // (Something may be mounted over what is theirs: that hides them, not Chatty.)
    path != Path::new("/proc") && (gone || matches!(error.kind(), ErrorKind::PermissionDenied | ErrorKind::InvalidData))
}

/// Whether the kernel itself answers for `file`, as part of /proc.
#[allow(unsafe_code)]
fn in_proc(file: &File) -> Result<bool> {
    const PROC: i64 = 0x9fa0; // PROC_SUPER_MAGIC (its type differs between C libraries)
                              // SAFETY: all zeros is a valid value of this plain struct of numbers.
    let mut found: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the file is open, and `found` is writable and of the type the call fills in.
    match unsafe { libc::fstatfs(std::os::fd::AsRawFd::as_raw_fd(file), &mut found) } {
        0 => Ok(found.f_type as i64 == PROC),
        _ => Err(Error::last_os_error()),
    }
}

/// How many files Chatty may open, and how much memory it may lock. (Asking opens no file.)
#[allow(unsafe_code)]
fn limits() -> [libc::rlim_t; 2] {
    [libc::RLIMIT_NOFILE, libc::RLIMIT_MEMLOCK].map(|which| {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: getrlimit writes into a valid rlimit. If it could fail, the limit would be 0.
        unsafe { libc::getrlimit(which, &mut limit) };
        limit.rlim_cur
    })
}

/// The watch begins: Chatty changes these limits no more.
pub fn remember_limits() {
    *lock(&LIMITS) = Some(limits());
}

/// What kept the watchdog from seeing all there is since the last call.
pub fn unseen() -> Vec<String> {
    let mut found: Vec<String> = lock(&UNSEEN).take().into_iter().collect();
    // /proc may be there and tell of other programs than those Chatty runs among: then its number there is another.
    let here = read_link("/proc/self");
    if here.is_ok_and(|number| number.to_str() != Some(&std::process::id().to_string())) {
        found.push("/proc shows other programs than those that run beside Chatty".into());
    }
    if let Some(before) = *lock(&LIMITS) {
        let what = ["how many files Chatty may open", "how much memory Chatty may lock"];
        let lowered = limits().into_iter().zip(before).zip(what).filter(|((now, before), _)| now < before);
        found.extend(lowered.map(|(_, what)| format!("another program lowered {what}")));
    }
    found
}
