//! Reading /proc so that a look that saw nothing can't pass for one that found nothing.
//!
//! Another program of yours can lower how many files Chatty may open (`prlimit`), and whoever
//! starts Chatty chooses what it finds at /proc. So every read of the watchdog's goes through
//! here, and what it could not read, though it should have, is kept for [`unseen`].

use super::lock;
use std::fs::File;
use std::io::{Error, ErrorKind, Read, Result};
use std::path::Path;
use std::sync::Mutex;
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
        let mut file = File::open(path)?;
        if of_this_process(path) && !in_proc(&file)? {
            return Err(Error::new(ErrorKind::InvalidData, "something else is in its place"));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned()) // (a path in it may be any bytes)
    })
}

/// The names in a folder of /proc.
pub fn list(path: impl AsRef<Path>) -> Result<Vec<String>> {
    let path = path.as_ref();
    noted(path, || std::fs::read_dir(path)?.map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned())).collect())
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
    path != Path::new("/proc") && (gone || error.kind() == ErrorKind::PermissionDenied)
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
    let here = std::fs::read_link("/proc/self");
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
