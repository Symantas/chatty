// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Secrets in guarded memory, with tampering detected.
//!
//! An ordinary variable sits on the heap or stack next to everything else: it
//! can be swapped to disk, end up in a crash dump, be copied into a child
//! process, be overrun by a neighbouring bug, or be changed by anything that
//! can write the process's memory without anyone noticing. A `Locked` secret
//! instead lives on a page of its own:
//!
//! * with an inaccessible **guard page** on each side, so a stray read or write
//!   past either end crashes instead of leaking or corrupting it;
//! * **locked in RAM** (mlock / VirtualLock), so it is never written to swap. On
//!   Windows only while it is readable: Windows lets go of a page made
//!   inaccessible, so every use locks it again before the secret is decrypted,
//!   and in between only ciphertext can reach the disk. A system may refuse to
//!   lock: Chatty goes on, and says so (`swap_risk`);
//! * left out of core dumps (MADV_DONTDUMP) and **wiped in any child process**
//!   (MADV_WIPEONFORK) on Linux;
//! * **inaccessible while not in use**: the page is readable only for the
//!   moment `with` runs, so even a bug in Chatty that reads a wild pointer
//!   cannot reach it;
//! * **sealed with a tag**, a keyed hash (HMAC-SHA-256) of its contents under a
//!   random key kept on the same page. Every use, and the watchdog in
//!   `integrity` every few seconds, checks the tag; a mismatch means something
//!   changed the secret behind Chatty's back (another process writing its
//!   memory, a fault-injection attack), and Chatty wipes its keys and stops.
//!
//! * **out of the kernel's own reach** on Linux where the kernel offers it
//!   (memfd_secret, on by default since 6.5): the page is taken out of the
//!   kernel's map of memory, so `/proc/<pid>/mem`, ptrace and most kernel bugs
//!   that read memory cannot get it, administrator or not. (An administrator who
//!   makes Chatty itself run other code still can.) While such a page
//!   exists the computer does not hibernate, so it never reaches the disk. Enough
//!   of them are ready before the passphrase is asked for (`reserve`), and where
//!   the kernel offers them but Chatty gets too few, the keys stay locked;
//! * **encrypted between uses** on Windows (CryptProtectMemory), under a key
//!   that only the Windows kernel holds: a copy of Chatty's memory (a dump, a
//!   device reading RAM) holds only ciphertext unless it was taken during a
//!   use, or includes the kernel's memory too.
//!
//! The tag stops blind changes, not an attacker who can read all of Chatty's
//! memory: they could recompute it. That reader is what the kernel guard
//! (`guard`) and `hardening` are for.
//!
//! Where an OS lacks page protection, the secret falls back to the heap with
//! the tag and the wiping, but without guard pages or locking.

use crate::crypto::constant_time_eq;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, TryLockError, Weak};
use std::time::{Duration, Instant};

const TAG_KEY: usize = 32;

/// A secret of `N` bytes in guarded memory.
pub struct Locked<const N: usize> {
    region: Arc<Region>,
}

impl<const N: usize> Locked<N> {
    /// Make a secret, written straight into its guarded page by `fill`, so it
    /// never exists anywhere else.
    pub fn new(fill: impl FnOnce(&mut [u8; N])) -> Self {
        assert!(TAG_KEY + N <= pages::page_size(), "a Locked secret must fit on one page");
        let pages = pages::Pages::new(TAG_KEY + N);
        let region = Region { pages, len: N, tag: Mutex::new([0; 32]) };
        {
            let data = region.data_mut();
            crate::crypto::fill_random(&mut data[..TAG_KEY]);
            let secret: &mut [u8; N] = (&mut data[TAG_KEY..TAG_KEY + N]).try_into().expect("N bytes");
            fill(secret);
        }
        *region.tag.lock().unwrap_or_else(|e| e.into_inner()) = region.compute_tag();
        region.pages.shut();
        let region = Arc::new(region);
        register(&region);
        crate::hardening::scrub_stack(); // (the tag was made from the secret)
        Locked { region }
    }

    /// Copy `secret` in. The caller wipes its own copy.
    pub fn from_bytes(secret: &[u8; N]) -> Self {
        Self::new(|slot| slot.copy_from_slice(secret))
    }

    /// Use the secret. The page is readable only while `f` runs; if the secret
    /// was changed since it was made, Chatty stops (see `integrity::tamper`).
    pub fn with<R>(&self, f: impl FnOnce(&[u8; N]) -> R) -> R {
        let result = self.used(f);
        // Checking the tag alone leaves copies of the secret on the stack and in registers.
        crate::hardening::scrub_stack();
        result
    }

    #[inline(never)]
    fn used<R>(&self, f: impl FnOnce(&[u8; N]) -> R) -> R {
        let region = &*self.region;
        let tag = region.tag.lock().unwrap_or_else(|e| e.into_inner());
        let open = region.pages.open(pages::Access::Read);
        if !constant_time_eq(&region.compute_tag(), &*tag) {
            drop(open);
            drop(tag); // `tamper` wipes this secret too, and needs its lock for that
            crate::integrity::tamper(crate::integrity::Finding::SecretModified);
        }
        let secret: &[u8; N] = region.data()[TAG_KEY..TAG_KEY + N].try_into().expect("N bytes");
        let result = f(secret);
        // Once more: a bit can also be changed after the check above, however long `f` takes. Then `result` may be wrong, and
        // goes nowhere.
        if !constant_time_eq(&region.compute_tag(), &*tag) {
            drop(open);
            drop(tag);
            crate::integrity::tamper(crate::integrity::Finding::SecretModified);
        }
        result
    }

    /// Change the secret in place. As in [`with`](Self::with), the page is open
    /// only while `f` runs, and a secret changed by someone else stops Chatty.
    pub fn update<R>(&mut self, f: impl FnOnce(&mut [u8; N]) -> R) -> R {
        let result = self.changed(f);
        crate::hardening::scrub_stack();
        result
    }

    #[inline(never)]
    fn changed<R>(&mut self, f: impl FnOnce(&mut [u8; N]) -> R) -> R {
        let region = &*self.region;
        let mut tag = region.tag.lock().unwrap_or_else(|e| e.into_inner());
        let open = region.pages.open(pages::Access::ReadWrite);
        if !constant_time_eq(&region.compute_tag(), &*tag) {
            drop(open);
            drop(tag);
            crate::integrity::tamper(crate::integrity::Finding::SecretModified);
        }
        let secret: &mut [u8; N] = (&mut region.data_mut()[TAG_KEY..TAG_KEY + N]).try_into().expect("N bytes");
        let result = f(secret);
        *tag = region.compute_tag();
        result
    }

    /// Overwrite one byte without updating the tag, as an attacker would.
    #[cfg(test)]
    pub(crate) fn tamper_for_test(&self) {
        let _open = self.region.pages.open(pages::Access::ReadWrite);
        self.region.data_mut()[TAG_KEY] ^= 1;
    }

    /// Where the secret's page is, to test the guard pages around it.
    #[cfg(all(test, unix))]
    pub(crate) fn address_for_test(&self) -> usize {
        self.region.pages.data_ptr() as usize
    }
}

impl<const N: usize> fmt::Debug for Locked<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Locked(..)")
    }
}

struct Region {
    pages: pages::Pages,
    len: usize,
    /// The expected HMAC of the secret; its lock also serialises every use of the page.
    tag: Mutex<[u8; 32]>,
}

// SAFETY: the page is reached only while holding `tag`'s lock (`with`, `update`, `verify`, `wipe`).
#[allow(unsafe_code)]
unsafe impl Send for Region {}
// SAFETY: as for Send: shared use goes through `tag`'s lock.
#[allow(unsafe_code)]
unsafe impl Sync for Region {}

impl Region {
    /// The tag key and the secret. Only while the page is readable.
    fn data(&self) -> &[u8] {
        self.pages.slice(TAG_KEY + self.len)
    }

    #[allow(clippy::mut_from_ref)]
    fn data_mut(&self) -> &mut [u8] {
        self.pages.slice_mut(TAG_KEY + self.len)
    }

    #[inline(never)]
    fn compute_tag(&self) -> [u8; 32] {
        let data = self.data();
        let mut mac = Hmac::<Sha256>::new_from_slice(&data[..TAG_KEY]).expect("HMAC takes any key");
        mac.update(&data[TAG_KEY..]);
        mac.finalize().into_bytes().into()
    }

    /// Whether the page was kept out of the swap file at its last use, and is until the next.
    fn kept_in_ram(&self) -> bool {
        let _tag = self.tag.lock().unwrap_or_else(|e| e.into_inner());
        self.pages.kept_in_ram()
    }

    #[inline(never)]
    fn verify(&self) -> bool {
        let tag = self.tag.lock().unwrap_or_else(|e| e.into_inner());
        let _open = self.pages.open(pages::Access::Read);
        constant_time_eq(&self.compute_tag(), &*tag)
    }

    /// Zero the page for good, for a process that is stopping: once no other
    /// thread is using it, and so that none can use it again (they wait for a
    /// lock that is never given back). False if it was in use until `deadline`.
    fn wipe(&self, deadline: Instant) -> bool {
        let Some(tag) = lock_until(&self.tag, deadline) else { return false };
        std::mem::forget(tag);
        self.pages.protect(pages::Access::ReadWrite);
        zeroize::Zeroize::zeroize(self.data_mut());
        self.pages.protect(pages::Access::None);
        true
    }
}

static REGISTRY: Mutex<Vec<Weak<Region>>> = Mutex::new(Vec::new());

fn register(region: &Arc<Region>) {
    let mut all = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    all.retain(|r| r.strong_count() > 0);
    all.push(Arc::downgrade(region));
}

/// Check every live secret's tag. False if any was changed.
pub(crate) fn verify_all() -> bool {
    let live: Vec<Arc<Region>> = REGISTRY.lock().unwrap_or_else(|e| e.into_inner()).iter().filter_map(Weak::upgrade).collect();
    let unchanged = live.iter().all(|r| r.verify());
    crate::hardening::scrub_stack(); // (as in `with`: the thread that checks them lives on)
    unchanged
}

/// How many secrets are in guarded memory now.
pub fn count() -> usize {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|r| r.strong_count() > 0).count()
}

/// Whether secrets get guard pages and locking here, or only the heap fallback.
pub fn guarded() -> bool {
    pages::GUARDED
}

/// What else keeps the secrets' pages from being read here, for `chatty guard`.
pub fn extra_protection() -> Option<&'static str> {
    let probe = Locked::<32>::new(|_| ());
    probe.region.pages.extra_protection()
}

/// More secrets than Chatty holds at once in all but the largest chats.
const PROBES: usize = 64;

/// How many more secrets can get `extra_protection` now, if that is fewer than
/// `PROBES`: hidden pages count towards what the system lets a program lock in memory.
pub fn extra_protection_limit() -> Option<usize> {
    let probes: Vec<Locked<32>> = (0..PROBES).map(|_| Locked::new(|_| ())).collect();
    let hidden = probes.iter().filter(|p| p.region.pages.extra_protection().is_some()).count();
    (hidden < PROBES).then_some(hidden)
}

/// What to tell the user if this system does not keep all of Chatty's keys out
/// of its swap file: those there are now, and `PROBES` more. None if it does.
pub fn swap_risk() -> Option<String> {
    let probes: Vec<Locked<32>> = (0..PROBES).map(|_| Locked::new(|_| ())).collect();
    probes.iter().for_each(|probe| probe.with(|_| ())); // on Windows, each use locks anew
    let live: Vec<Arc<Region>> = REGISTRY.lock().unwrap_or_else(|e| e.into_inner()).iter().filter_map(Weak::upgrade).collect();
    let kept = live.iter().filter(|region| region.kept_in_ram()).count();
    (kept < live.len()).then(|| swap_warning(kept))
}

fn swap_warning(kept: usize) -> String {
    let what = match kept {
        0 => "this system does not keep Chatty's keys in memory only: it may write them to its swap file, on the disk.".to_owned(),
        _ => format!(
            "this system keeps only {kept} of Chatty's keys at a time in memory only: it may write any others to its swap file, on the disk."
        ),
    };
    let remedy = if cfg!(unix) { " A higher limit on locked memory (see 'ulimit -l') prevents that." } else { "" };
    what + remedy
}

/// Have hidden pages ready for the keys to come, before the passphrase is asked for: whoever opened Chatty's
/// memory as it started can read a key on any other page. An error says why the keys must stay locked. A system
/// that has no hidden pages at all is no error: see [`hidden`].
pub fn reserve() -> Result<(), String> {
    pages::reserve(PROBES).map_err(|got| {
        format!(
            "this system hides only {got} of the {PROBES} pages of memory that Chatty wants for your keys, so other programs might read \
             the rest. A higher limit on locked memory helps (see 'ulimit -l'); if you did not lower it, another program may have"
        )
    })
}

/// Whether every key now is on a hidden page, or why not. None: this system has no such pages.
#[cfg(target_os = "linux")]
pub fn hidden() -> Option<Result<(), String>> {
    if !pages::offered() {
        return None;
    }
    let live: Vec<Arc<Region>> = REGISTRY.lock().unwrap_or_else(|e| e.into_inner()).iter().filter_map(Weak::upgrade).collect();
    let open = live.iter().filter(|region| region.pages.extra_protection().is_none()).count();
    Some(if open == 0 { Ok(()) } else { Err(format!("{open} of Chatty's keys are not on hidden pages of memory (see 'ulimit -l')")) })
}

/// How long `wipe_all` waits for keys that other threads are using. A use takes
/// far less; a thread that is stuck in one must not keep Chatty from stopping.
const WIPE_WITHIN: Duration = Duration::from_millis(500);

/// Wipe every live secret, for a process about to stop because of tampering.
/// False if one was in use all the time: it goes when the process ends, at once.
pub(crate) fn wipe_all() -> bool {
    let deadline = Instant::now() + WIPE_WITHIN;
    let Some(all) = lock_until(&REGISTRY, deadline) else { return false };
    let live: Vec<Arc<Region>> = all.iter().filter_map(Weak::upgrade).collect();
    std::mem::forget(all); // no new secret from here on
                           // All that are free first, so that one in use does not cost the others their turn.
    let busy: Vec<_> = live.iter().filter(|region| !region.wipe(Instant::now())).collect();
    // Not `all`: it would skip the rest after the first that stays in use.
    busy.into_iter().filter(|region| !region.wipe(deadline)).count() == 0
}

/// Take a lock that another thread, or this one, may hold: give up at `deadline`.
fn lock_until<T>(lock: &Mutex<T>, deadline: Instant) -> Option<MutexGuard<'_, T>> {
    loop {
        match lock.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(e)) => return Some(e.into_inner()),
            Err(TryLockError::WouldBlock) if Instant::now() >= deadline => return None,
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
}

/// One secret page between two guard pages, per platform.
#[allow(unsafe_code)]
mod pages {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Access {
        None,
        Read,
        ReadWrite,
    }

    /// Makes the page accessible until dropped.
    pub struct Open<'a>(&'a Pages);

    impl Drop for Open<'_> {
        fn drop(&mut self) {
            self.0.shut();
        }
    }

    impl Pages {
        pub fn open(&self, access: Access) -> Open<'_> {
            #[cfg(windows)]
            {
                self.lock();
                self.decrypt();
            }
            self.protect(access);
            Open(self)
        }

        /// Make the page inaccessible (and on Windows, encrypted) until the next use.
        pub fn shut(&self) {
            #[cfg(windows)]
            self.encrypt();
            self.protect(Access::None);
        }

        pub fn slice(&self, len: usize) -> &[u8] {
            // SAFETY: data_ptr points to at least one page of our own, len <= page.
            unsafe { std::slice::from_raw_parts(self.data_ptr(), len) }
        }

        #[allow(clippy::mut_from_ref)]
        pub fn slice_mut(&self, len: usize) -> &mut [u8] {
            // SAFETY: as above; callers hold the region's lock, or are making or dropping it.
            unsafe { std::slice::from_raw_parts_mut(self.data_ptr(), len) }
        }
    }

    #[cfg(unix)]
    pub const GUARDED: bool = true;

    #[cfg(unix)]
    pub fn page_size() -> usize {
        // SAFETY: sysconf has no side effects.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if size > 0 {
            size as usize
        } else {
            4096
        }
    }

    #[cfg(unix)]
    pub struct Pages {
        base: *mut u8,
        page: usize,
        /// The page is a memfd_secret one: the kernel itself cannot read it.
        hidden: bool,
        /// The page is locked in RAM (a hidden one always is).
        locked: bool,
    }

    // SAFETY: a mapping of its own, which only the owner of this value uses.
    #[cfg(unix)]
    unsafe impl Send for Pages {}

    /// Hidden pages that hold nothing yet, writable, for the next secrets.
    #[cfg(unix)]
    static SPARE: std::sync::Mutex<Vec<Pages>> = std::sync::Mutex::new(Vec::new());
    /// How many of them to keep: a page that is given back goes there first.
    #[cfg(unix)]
    static WANTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    #[cfg(unix)]
    fn spare() -> std::sync::MutexGuard<'static, Vec<Pages>> {
        SPARE.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Have `count` hidden pages ready. An error says how many there are, if this system has such pages.
    #[cfg(target_os = "linux")]
    pub fn reserve(count: usize) -> Result<(), usize> {
        WANTED.store(count, std::sync::atomic::Ordering::SeqCst);
        // A limit that Chatty may raise itself is no reason to go without.
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: getrlimit writes into, and setrlimit reads, a valid rlimit. Refused, it stays as it was.
        unsafe {
            if libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) == 0 && limit.rlim_cur < limit.rlim_max {
                limit.rlim_cur = limit.rlim_max;
                libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit);
            }
        }
        let mut spare = spare();
        while spare.len() < count {
            match Pages::map() {
                page if page.hidden => spare.push(page),
                _ if offered() => return Err(spare.len()),
                _ => return Ok(()),
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn reserve(_: usize) -> Result<(), usize> {
        Ok(())
    }

    /// Whether this kernel has hidden pages, even if it refuses one now.
    #[cfg(target_os = "linux")]
    pub fn offered() -> bool {
        // SAFETY: a new file descriptor, closed at once.
        unsafe {
            let fd = libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC as libc::c_ulong) as libc::c_int;
            if fd >= 0 {
                libc::close(fd);
            }
            fd >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
        }
    }

    /// Put a memfd_secret page at `at` (Linux 5.14 and later, where allowed). Such pages are
    /// locked in RAM, never dumped, and refused to ptrace and /proc/<pid>/mem.
    #[cfg(target_os = "linux")]
    fn map_hidden(at: *mut u8, page: usize) -> bool {
        // SAFETY: a new file descriptor, sized, mapped over a page of our own
        // reservation and closed (the mapping keeps the memory). If mmap fails,
        // the caller maps an ordinary page there.
        unsafe {
            let fd = libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC as libc::c_ulong) as libc::c_int;
            if fd < 0 {
                return false;
            }
            let mapped = libc::ftruncate(fd, page as libc::off_t) == 0
                && libc::mmap(at.cast(), page, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_FIXED, fd, 0)
                    != libc::MAP_FAILED;
            libc::close(fd);
            // Ubuntu's kernels count the page towards the limit on locked memory only when it is
            // first used, and past the limit that use would kill Chatty (SIGBUS). So have the
            // kernel use it first: for the kernel it is only an error. (The bare system call: the
            // C library's getrandom may write to the page without the kernel.)
            let usable = mapped && libc::syscall(libc::SYS_getrandom, at, 1usize, 0u32) == 1;
            // Shared memory cannot be wiped in a child process; leave it out of the child instead.
            usable && libc::madvise(at.cast(), page, libc::MADV_DONTFORK) == 0
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    fn map_hidden(_: *mut u8, _: usize) -> bool {
        false
    }

    #[cfg(unix)]
    impl Pages {
        pub fn new(_used: usize) -> Pages {
            let ready = spare().pop();
            ready.unwrap_or_else(Pages::map)
        }

        fn map() -> Pages {
            let page = page_size();
            // SAFETY: an anonymous private mapping of three pages, all inaccessible;
            // the middle one is then opened for writing. Failure aborts: Chatty
            // will not keep a key in unprotected memory silently.
            unsafe {
                let base = libc::mmap(std::ptr::null_mut(), 3 * page, libc::PROT_NONE, libc::MAP_PRIVATE | libc::MAP_ANON, -1, 0);
                assert!(base != libc::MAP_FAILED, "cannot map a page for a secret: {}", std::io::Error::last_os_error());
                let data = (base as *mut u8).add(page);
                if map_hidden(data, page) {
                    return Pages { base: base as *mut u8, page, hidden: true, locked: true };
                }
                // A failed attempt may have left something there: start from a clean page.
                let fixed = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED;
                assert!(libc::mmap(data.cast(), page, libc::PROT_NONE, fixed, -1, 0) != libc::MAP_FAILED);
                assert_eq!(libc::mprotect(data.cast(), page, libc::PROT_READ | libc::PROT_WRITE), 0);
                let locked = libc::mlock(data.cast(), page) == 0; // RLIMIT_MEMLOCK may refuse: see `swap_risk`
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    libc::madvise(data.cast(), page, libc::MADV_DONTDUMP);
                    libc::madvise(data.cast(), page, libc::MADV_WIPEONFORK);
                }
                Pages { base: base as *mut u8, page, hidden: false, locked }
            }
        }

        pub fn extra_protection(&self) -> Option<&'static str> {
            self.hidden.then_some(
                "taken out of the kernel's own view of memory, so ptrace and /proc cannot copy them, not even for an administrator",
            )
        }

        pub fn kept_in_ram(&self) -> bool {
            self.locked
        }

        pub fn data_ptr(&self) -> *mut u8 {
            // SAFETY: the mapping is three pages long.
            unsafe { self.base.add(self.page) }
        }

        pub fn protect(&self, access: Access) {
            let prot = match access {
                Access::None => libc::PROT_NONE,
                Access::Read => libc::PROT_READ,
                Access::ReadWrite => libc::PROT_READ | libc::PROT_WRITE,
            };
            // SAFETY: the data page is ours. A failure here would leave the page
            // open or shut for good: stop rather than go on wrong.
            let rc = unsafe { libc::mprotect(self.data_ptr().cast(), self.page, prot) };
            if rc != 0 {
                std::process::abort();
            }
        }
    }

    #[cfg(unix)]
    impl Drop for Pages {
        fn drop(&mut self) {
            self.protect(Access::ReadWrite);
            zeroize::Zeroize::zeroize(self.slice_mut(self.page));
            // (Only a hidden page takes the lock: `reserve` holds it while it drops one that is not.)
            if self.hidden {
                let mut spare = spare();
                if spare.len() < WANTED.load(std::sync::atomic::Ordering::SeqCst) {
                    spare.push(Pages { ..*self });
                    return;
                }
            }
            // SAFETY: unlock and unmap what new() mapped; nothing refers to it any more.
            unsafe {
                libc::munlock(self.data_ptr().cast(), self.page);
                libc::munmap(self.base.cast(), 3 * self.page);
            }
        }
    }

    #[cfg(windows)]
    pub const GUARDED: bool = true;

    #[cfg(windows)]
    pub fn page_size() -> usize {
        4096 // every Windows Chatty runs on (x86-64, ARM64)
    }

    #[cfg(windows)]
    pub struct Pages {
        base: *mut u8,
        /// How much of the page is in use, in whole blocks of CryptProtectMemory.
        used: u32,
        /// Whether that part is encrypted now. Changes only under the region's lock.
        encrypted: std::sync::atomic::AtomicBool,
        /// Whether the page was locked in RAM when last opened. Changes as `encrypted` does.
        locked: std::sync::atomic::AtomicBool,
    }

    #[cfg(windows)]
    impl Pages {
        pub fn new(used: usize) -> Pages {
            use crate::winapi::*;
            let page = page_size();
            // SAFETY: reserve and commit three inaccessible pages; open the middle one.
            unsafe {
                let base = VirtualAlloc(std::ptr::null_mut(), 3 * page, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
                assert!(!base.is_null(), "cannot allocate a page for a secret: {}", std::io::Error::last_os_error());
                let data = (base as *mut u8).add(page);
                let mut old = 0;
                assert!(VirtualProtect(data.cast(), page, PAGE_READWRITE, &mut old) != 0);
                let pages =
                    Pages { base: base as *mut u8, used: used.next_multiple_of(16) as u32, encrypted: false.into(), locked: false.into() };
                pages.lock(); // before a secret is written there
                pages
            }
        }

        /// Keep the page in RAM until it is shut: Windows cannot lock an inaccessible
        /// page, and unlocks one that is made so. Called before anything secret is
        /// readable there. If Windows refuses, Chatty goes on: see `swap_risk`.
        fn lock(&self) {
            self.protect(Access::ReadWrite);
            // SAFETY: our own committed page, accessible now.
            let done = unsafe { crate::winapi::VirtualLock(self.data_ptr().cast(), page_size()) } != 0;
            self.locked.store(done, std::sync::atomic::Ordering::SeqCst);
        }

        /// Locked while it was in the clear, and encrypted since (it is no longer locked).
        pub fn kept_in_ram(&self) -> bool {
            self.locked.load(std::sync::atomic::Ordering::SeqCst) && self.encrypted.load(std::sync::atomic::Ordering::SeqCst)
        }

        pub fn extra_protection(&self) -> Option<&'static str> {
            self.encrypted.load(std::sync::atomic::Ordering::SeqCst).then_some("encrypted between uses, with a key only Windows holds")
        }

        /// Encrypt the secret where it is, before the page is shut and with that
        /// unlocked. If Windows cannot, it stays as it was: the page is still
        /// shut, as before, but no longer kept out of the swap file.
        pub fn encrypt(&self) {
            self.protect(Access::ReadWrite);
            // SAFETY: `used` bytes of our own page, writable now, a multiple of the block size.
            let done = unsafe { crate::winapi::CryptProtectMemory(self.data_ptr().cast(), self.used, 0) } != 0;
            self.encrypted.store(done, std::sync::atomic::Ordering::SeqCst);
        }

        pub fn decrypt(&self) {
            if !self.encrypted.swap(false, std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            // SAFETY: as in `encrypt`: `lock` made the page writable. If it fails the tag will not match, and Chatty stops.
            unsafe { crate::winapi::CryptUnprotectMemory(self.data_ptr().cast(), self.used, 0) };
        }

        pub fn data_ptr(&self) -> *mut u8 {
            // SAFETY: the allocation is three pages long.
            unsafe { self.base.add(page_size()) }
        }

        pub fn protect(&self, access: Access) {
            use crate::winapi::*;
            let prot = match access {
                Access::None => PAGE_NOACCESS,
                Access::Read => PAGE_READONLY,
                Access::ReadWrite => PAGE_READWRITE,
            };
            let mut old = 0;
            // SAFETY: the data page is ours.
            if unsafe { VirtualProtect(self.data_ptr().cast(), page_size(), prot, &mut old) } == 0 {
                std::process::abort();
            }
        }
    }

    #[cfg(windows)]
    impl Drop for Pages {
        fn drop(&mut self) {
            use crate::winapi::*;
            self.protect(Access::ReadWrite);
            zeroize::Zeroize::zeroize(self.slice_mut(page_size()));
            // SAFETY: free what new() allocated (shut, so no longer locked).
            unsafe {
                VirtualFree(self.base.cast(), 0, MEM_RELEASE);
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    pub const GUARDED: bool = false;

    #[cfg(not(any(unix, windows)))]
    pub fn page_size() -> usize {
        4096
    }

    /// Elsewhere: the heap, with the tag and wiping but no page protection.
    #[cfg(not(any(unix, windows)))]
    pub struct Pages {
        data: Box<std::cell::UnsafeCell<[u8; 4096]>>,
    }

    #[cfg(not(any(unix, windows)))]
    impl Pages {
        pub fn new(_used: usize) -> Pages {
            Pages { data: Box::new(std::cell::UnsafeCell::new([0; 4096])) }
        }

        pub fn extra_protection(&self) -> Option<&'static str> {
            None
        }

        pub fn kept_in_ram(&self) -> bool {
            false
        }

        pub fn data_ptr(&self) -> *mut u8 {
            self.data.get().cast()
        }

        pub fn protect(&self, _: Access) {}
    }

    #[cfg(not(any(unix, windows)))]
    impl Drop for Pages {
        fn drop(&mut self) {
            zeroize::Zeroize::zeroize(self.slice_mut(4096));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_reads_back_and_is_verified() {
        let secret = Locked::<32>::from_bytes(&[7; 32]);
        assert_eq!(secret.with(|s| *s), [7; 32]);
        assert!(verify_all());
        assert!(count() >= 1);
        // Concurrent users take turns; none finds the page shut under it.
        let secret = Arc::new(secret);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let secret = secret.clone();
                std::thread::spawn(move || (0..200).all(|_| secret.with(|s| s[31] == 7)))
            })
            .collect();
        assert!(threads.into_iter().all(|t| t.join().unwrap()));
    }

    /// Run `name` in a child test process with CHATTY_LOCKED_CHILD set (to `value`); return its exit status.
    fn in_child(name: &str) -> std::process::ExitStatus {
        in_child_with(name, "1")
    }

    fn in_child_with(name: &str, value: &str) -> std::process::ExitStatus {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env("CHATTY_LOCKED_CHILD", value)
            .status()
            .unwrap()
    }

    /// Between the check before a use and the end of the use: one bit, whether that takes no time or some.
    #[test]
    fn a_bit_that_flips_while_a_secret_is_used_stops_the_process() {
        if let Ok(takes) = std::env::var("CHATTY_LOCKED_CHILD") {
            let secret = Locked::<32>::from_bytes(&[1; 32]);
            secret.with(|_| {
                let takes = Duration::from_millis(takes.parse().unwrap());
                std::thread::sleep(takes / 2);
                secret.region.pages.protect(pages::Access::ReadWrite);
                secret.region.data_mut()[TAG_KEY] ^= 1;
                secret.region.pages.protect(pages::Access::Read);
                std::thread::sleep(takes / 2);
            }); // must not return
            std::process::exit(0);
        }
        for takes in ["0", "300"] {
            let status = in_child_with("locked::tests::a_bit_that_flips_while_a_secret_is_used_stops_the_process", takes);
            assert_eq!(status.code(), Some(crate::integrity::TAMPER_EXIT), "{takes} ms: {status:?}");
        }
    }

    #[test]
    fn a_changed_secret_stops_the_process() {
        if std::env::var_os("CHATTY_LOCKED_CHILD").is_some() {
            let secret = Locked::<32>::from_bytes(&[1; 32]);
            secret.tamper_for_test();
            assert!(!verify_all());
            secret.with(|_| ()); // must not return
            std::process::exit(0);
        }
        let status = in_child("locked::tests::a_changed_secret_stops_the_process");
        assert_eq!(status.code(), Some(crate::integrity::TAMPER_EXIT), "{status:?}");
    }

    /// Chatty stops while other threads use their keys: it wipes between two
    /// uses, never under one, so it exits as it should instead of crashing.
    #[test]
    fn stopping_while_keys_are_in_use_never_crashes() {
        if std::env::var_os("CHATTY_LOCKED_CHILD").is_some() {
            let secrets: Vec<_> = (0..4).map(|_| Arc::new(Locked::<32>::from_bytes(&[1; 32]))).collect();
            for secret in secrets.iter().chain(&secrets) {
                let secret = secret.clone();
                std::thread::spawn(move || loop {
                    secret.with(|s| assert_eq!(s[..], [1; 32]));
                });
            }
            for _ in 0..4 {
                // Several threads notice at once: one stops Chatty, the others wait.
                std::thread::spawn(|| crate::integrity::tamper(crate::integrity::Finding::SecretModified));
            }
            std::thread::sleep(Duration::from_secs(10));
            std::process::exit(0);
        }
        for _ in 0..20 {
            let status = in_child("locked::tests::stopping_while_keys_are_in_use_never_crashes");
            assert_eq!(status.code(), Some(crate::integrity::TAMPER_EXIT), "{status:?}");
        }
    }

    #[test]
    fn a_key_in_use_does_not_keep_the_others_from_being_wiped() {
        if std::env::var_os("CHATTY_LOCKED_CHILD").is_some() {
            let (stuck, free) = (Arc::new(Locked::<32>::from_bytes(&[1; 32])), Locked::<32>::from_bytes(&[2; 32]));
            let user = stuck.clone();
            let (tell, told) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                user.with(|_| {
                    tell.send(()).unwrap();
                    std::thread::sleep(Duration::from_secs(20));
                })
            });
            told.recv().unwrap();
            let started = Instant::now();
            assert!(!wipe_all()); // and it says so
            assert!(started.elapsed() < WIPE_WITHIN * 4);
            free.region.pages.protect(pages::Access::Read);
            assert_eq!(free.region.data(), [0; TAG_KEY + 32]);
            std::process::exit(42);
        }
        let status = in_child("locked::tests::a_key_in_use_does_not_keep_the_others_from_being_wiped");
        assert_eq!(status.code(), Some(42), "{status:?}");
    }

    /// With little memory to lock, only the first few secrets are hidden, and `chatty guard` can say how many.
    #[test]
    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn a_low_limit_on_locked_memory_shows_in_the_count() {
        if std::env::var_os("CHATTY_LOCKED_CHILD").is_some() {
            if extra_protection().is_none() {
                std::process::exit(42); // no memfd_secret here
            }
            assert_eq!(extra_protection_limit(), None, "raised by the parent's limit?");
            let limit = libc::rlimit { rlim_cur: 5 * pages::page_size() as libc::rlim_t, rlim_max: 5 * pages::page_size() as libc::rlim_t };
            // SAFETY: lowers this child's own limit; and gives up root, whom it does not bind.
            unsafe {
                assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit), 0);
                if libc::geteuid() == 0 {
                    assert_eq!(libc::setuid(65534), 0);
                }
            }
            // Fewer than five where the kernel counts all of a user's programs together, as Ubuntu's does.
            assert!(matches!(extra_protection_limit(), Some(0..=5)), "{:?}", extra_protection_limit());
            std::process::exit(42);
        }
        let status = in_child("locked::tests::a_low_limit_on_locked_memory_shows_in_the_count");
        assert_eq!(status.code(), Some(42), "{status:?}");
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn limit_locked_memory(pages: usize) {
        let bytes = (pages * pages::page_size()) as libc::rlim_t;
        let limit = libc::rlimit { rlim_cur: bytes, rlim_max: bytes };
        // SAFETY: lowers this child's own limit; and gives up root, whom it does not bind.
        unsafe {
            assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit), 0);
            if libc::geteuid() == 0 {
                assert_eq!(libc::setuid(65534), 0);
                // (Changing the user closed the process's own memory to it, which the watchdog needs at its start.)
                assert_eq!(libc::prctl(libc::PR_SET_DUMPABLE, 1 as libc::c_ulong), 0);
            }
        }
    }

    /// Another program lowers the limit after Chatty started: the keys still get hidden pages.
    #[test]
    #[cfg(target_os = "linux")]
    fn keys_get_the_hidden_pages_that_were_reserved() {
        if std::env::var_os("CHATTY_LOCKED_CHILD").is_some() {
            if extra_protection().is_none() {
                std::process::exit(42); // no memfd_secret here
            }
            assert_eq!(reserve(), Ok(()));
            limit_locked_memory(0);
            for _ in 0..2 {
                // (Twice: a page that is given back is ready for the next key, and empty.)
                let keys: Vec<Locked<32>> =
                    (0..PROBES).map(|_| Locked::new(|slot| assert_eq!(std::mem::replace(slot, [7; 32]), [0; 32]))).collect();
                assert_eq!(hidden_keys(&keys), PROBES);
                assert!(keys.iter().all(|key| key.with(|key| *key == [7; 32])));
            }
            assert_eq!(hidden(), Some(Ok(())));
            let _keys: Vec<Locked<32>> = (0..PROBES + 1).map(|_| Locked::new(|_| ())).collect();
            assert!(hidden().unwrap().unwrap_err().starts_with("1 of Chatty's keys"));
            std::process::exit(42);
        }
        let status = in_child("locked::tests::keys_get_the_hidden_pages_that_were_reserved");
        assert_eq!(status.code(), Some(42), "{status:?}");
    }

    #[cfg(target_os = "linux")]
    fn hidden_keys(keys: &[Locked<32>]) -> usize {
        keys.iter().filter(|key| key.region.pages.extra_protection().is_some()).count()
    }

    /// The limit was low from the start: the keys stay locked, and Chatty says why.
    #[test]
    #[cfg(target_os = "linux")]
    fn without_enough_hidden_pages_no_key_is_unlocked() {
        if std::env::var_os("CHATTY_LOCKED_CHILD").is_some() {
            if extra_protection().is_none() {
                std::process::exit(42); // no memfd_secret here
            }
            limit_locked_memory(5);
            crate::hardening::require_watchdog();
            crate::hardening::harden_process();
            let refused = crate::hardening::refuse_debugger().unwrap_err();
            assert!(refused.contains("ulimit -l") && refused.contains("Your keys stay locked"), "{refused}");
            std::process::exit(42);
        }
        let status = in_child("locked::tests::without_enough_hidden_pages_no_key_is_unlocked");
        assert_eq!(status.code(), Some(42), "{status:?}");
    }

    #[test]
    fn a_system_that_locks_pages_gives_no_swap_warning() {
        #[cfg(unix)]
        {
            let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: writes this process's limit into a valid rlimit.
            #[allow(unsafe_code)]
            unsafe {
                assert_eq!(libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit), 0);
            }
            if limit.rlim_cur < (1 << 20) {
                eprintln!("skipped: this system lets a program lock too little memory");
                return;
            }
        }
        assert_eq!(swap_risk(), None);
    }

    /// A key that the system does not lock in memory is not passed over in silence.
    #[test]
    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn a_failed_lock_is_reported() {
        if std::env::var_os("CHATTY_LOCKED_CHILD").is_some() {
            let first = Locked::<32>::from_bytes(&[1; 32]); // locked still
            let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: lowers this child's own limit; and gives up root, whom it does not bind.
            unsafe {
                assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit), 0);
                if libc::geteuid() == 0 {
                    assert_eq!(libc::setuid(65534), 0);
                }
            }
            assert_eq!(swap_risk(), Some(swap_warning(1)));
            crate::hardening::harden_process(); // says it, too: the parent looks
            assert_eq!(first.with(|s| *s), [1; 32]);
            assert_eq!(Locked::<32>::from_bytes(&[2; 32]).with(|s| *s), [2; 32]); // it works all the same
            std::process::exit(42);
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "locked::tests::a_failed_lock_is_reported", "--nocapture", "--test-threads=1"])
            .env("CHATTY_LOCKED_CHILD", "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(42), "{said}");
        assert_eq!(said.matches(&format!("Warning: {}", swap_warning(1))).count(), 1, "{said}");
    }

    /// Whether Windows holds the page at `address` in RAM. None: it is not even there now.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn locked_in_ram(address: *const u8) -> Option<bool> {
        use windows_sys::Win32::System::ProcessStatus::{K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION};
        const VALID: usize = 1;
        const LOCKED: usize = 1 << 22;
        let mut page = PSAPI_WORKING_SET_EX_INFORMATION { VirtualAddress: address.cast_mut().cast(), ..Default::default() };
        // SAFETY: one entry, passed with its size; Windows fills in its flags, which any number is valid for.
        let flags = unsafe {
            let process = crate::winapi::GetCurrentProcess();
            assert_ne!(K32QueryWorkingSetEx(process, (&raw mut page).cast(), size_of_val(&page) as u32), 0);
            page.VirtualAttributes.Flags
        };
        (flags & VALID != 0).then_some(flags & LOCKED != 0)
    }

    /// Asks Windows itself, at each of several uses: shutting the page unlocks it every time.
    #[test]
    #[cfg(windows)]
    fn the_page_is_locked_in_ram_at_every_use() {
        let mut secret = Locked::<32>::new(|slot| {
            assert_eq!(locked_in_ram(slot.as_ptr()), Some(true), "while it is made");
            *slot = [5; 32];
        });
        for turn in 0..3 {
            secret.with(|s| assert_eq!(locked_in_ram(s.as_ptr()), Some(true), "read, turn {turn}"));
            secret.update(|s| assert_eq!(locked_in_ram(s.as_ptr()), Some(true), "changed, turn {turn}"));
            assert!(secret.region.kept_in_ram());
            let _tag = secret.region.tag.lock().unwrap(); // the watchdog of another test stays out
            assert_ne!(locked_in_ram(secret.region.pages.data_ptr()), Some(true), "Windows keeps shut pages locked after all");
        }
        assert_eq!(secret.with(|s| *s), [5; 32]);
    }

    #[test]
    fn a_secret_changed_on_purpose_keeps_its_tag() {
        let mut secret = Locked::<32>::from_bytes(&[3; 32]);
        secret.update(|s| s[0] = 9);
        assert!(secret.with(|s| s[0] == 9 && s[1] == 3));
        assert!(verify_all());
    }

    /// What reads another process's memory (/proc/<pid>/mem, as a debugger or
    /// an administrator would) gets nothing from a hidden page, even an open one.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_hidden_page_cannot_be_read_through_the_kernel() {
        use std::os::unix::fs::FileExt;
        if extra_protection().is_none() {
            eprintln!("skipped: no memfd_secret here");
            return;
        }
        let secret = Locked::<32>::from_bytes(&[5; 32]);
        let ordinary = [5u8; 32];
        let mem = std::fs::File::open("/proc/self/mem").unwrap();
        let mut copy = [0u8; 32];
        mem.read_exact_at(&mut copy, ordinary.as_ptr() as u64).unwrap(); // this way of reading works
        assert_eq!(copy, ordinary);
        secret.with(|s| assert!(mem.read_exact_at(&mut copy, s.as_ptr() as u64).is_err()));
    }

    /// Between uses the page holds ciphertext, not the secret.
    #[test]
    #[cfg(windows)]
    fn the_page_is_encrypted_between_uses() {
        let secret = Locked::<32>::from_bytes(&[5; 32]);
        assert!(extra_protection().is_some());
        {
            let _tag = secret.region.tag.lock().unwrap(); // the watchdog of another test stays out
            secret.region.pages.protect(pages::Access::Read); // opened without decrypting
            assert!(!secret.region.data().windows(8).any(|w| w == [5; 8]));
            secret.region.pages.protect(pages::Access::None);
        }
        assert_eq!(secret.with(|s| *s), [5; 32]);
    }

    #[test]
    #[cfg(unix)]
    fn the_page_is_shut_between_uses() {
        if std::env::var_os("CHATTY_LOCKED_CHILD").is_some() {
            let secret = Locked::<32>::from_bytes(&[1; 32]);
            let address = secret.address_for_test() as *const u8;
            // SAFETY: deliberately reading the shut page: the process must crash.
            #[allow(unsafe_code)]
            let byte = unsafe { std::ptr::read_volatile(address) };
            println!("{byte}");
            std::process::exit(0);
        }
        use std::os::unix::process::ExitStatusExt;
        let status = in_child("locked::tests::the_page_is_shut_between_uses");
        assert!(matches!(status.signal(), Some(libc::SIGSEGV) | Some(libc::SIGBUS)), "{status:?}");
    }
}
