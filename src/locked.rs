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
//! * **locked in RAM** (mlock / VirtualLock), so it is never written to swap;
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
//! The tag stops blind changes, not an attacker who can read all of Chatty's
//! memory: they could recompute it. That reader is what the kernel guard
//! (`guard`) and `hardening` are for.
//!
//! Where an OS lacks page protection, the secret falls back to the heap with
//! the tag and the wiping, but without guard pages or locking.

use crate::crypto::constant_time_eq;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fmt;
use std::sync::{Arc, Mutex, Weak};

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
        let pages = pages::Pages::new();
        let region = Region { pages, len: N, tag: Mutex::new([0; 32]) };
        {
            let data = region.data_mut();
            crate::crypto::fill_random(&mut data[..TAG_KEY]);
            let secret: &mut [u8; N] = (&mut data[TAG_KEY..TAG_KEY + N]).try_into().expect("N bytes");
            fill(secret);
        }
        *region.tag.lock().unwrap_or_else(|e| e.into_inner()) = region.compute_tag();
        region.pages.protect(pages::Access::None);
        let region = Arc::new(region);
        register(&region);
        Locked { region }
    }

    /// Copy `secret` in. The caller wipes its own copy.
    pub fn from_bytes(secret: &[u8; N]) -> Self {
        Self::new(|slot| slot.copy_from_slice(secret))
    }

    /// Use the secret. The page is readable only while `f` runs; if the secret
    /// was changed since it was made, Chatty stops (see `integrity::tamper`).
    pub fn with<R>(&self, f: impl FnOnce(&[u8; N]) -> R) -> R {
        let region = &*self.region;
        let _tag = region.tag.lock().unwrap_or_else(|e| e.into_inner());
        let open = region.pages.open(pages::Access::Read);
        if !constant_time_eq(&region.compute_tag(), &*_tag) {
            drop(open);
            crate::integrity::tamper(crate::integrity::Finding::SecretModified);
        }
        let secret: &[u8; N] = region.data()[TAG_KEY..TAG_KEY + N].try_into().expect("N bytes");
        f(secret)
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

// SAFETY: the page is reached only through `tag`'s lock (`with`, `verify`), or by
// `wipe` on the way out of a process that is stopping.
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

    fn compute_tag(&self) -> [u8; 32] {
        let data = self.data();
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&data[..TAG_KEY]).expect("HMAC takes any key");
        mac.update(&data[TAG_KEY..]);
        mac.finalize().into_bytes().into()
    }

    fn verify(&self) -> bool {
        let tag = self.tag.lock().unwrap_or_else(|e| e.into_inner());
        let _open = self.pages.open(pages::Access::Read);
        constant_time_eq(&self.compute_tag(), &*tag)
    }

    /// Zero the page, without taking the lock: for a process that is stopping.
    fn wipe(&self) {
        self.pages.protect(pages::Access::ReadWrite);
        zeroize::Zeroize::zeroize(self.data_mut());
        self.pages.protect(pages::Access::None);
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
    live.iter().all(|r| r.verify())
}

/// How many secrets are in guarded memory now.
pub fn count() -> usize {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|r| r.strong_count() > 0).count()
}

/// Whether secrets get guard pages and locking here, or only the heap fallback.
pub fn guarded() -> bool {
    pages::GUARDED
}

/// Wipe every live secret, for a process about to stop because of tampering.
pub(crate) fn wipe_all() {
    // try_lock: never wait on a lock the tampering thread may hold.
    if let Ok(all) = REGISTRY.try_lock() {
        for region in all.iter().filter_map(Weak::upgrade) {
            region.wipe();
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
            self.0.protect(Access::None);
        }
    }

    impl Pages {
        pub fn open(&self, access: Access) -> Open<'_> {
            self.protect(access);
            Open(self)
        }

        pub fn slice(&self, len: usize) -> &[u8] {
            // SAFETY: data_ptr points to at least one page of our own, len <= page.
            unsafe { std::slice::from_raw_parts(self.data_ptr(), len) }
        }

        #[allow(clippy::mut_from_ref)]
        pub fn slice_mut(&self, len: usize) -> &mut [u8] {
            // SAFETY: as above; callers hold the region's lock or are wiping on exit.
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
    }

    #[cfg(unix)]
    impl Pages {
        pub fn new() -> Pages {
            let page = page_size();
            // SAFETY: an anonymous private mapping of three pages, all inaccessible;
            // the middle one is then opened for writing. Failure aborts: Chatty
            // will not keep a key in unprotected memory silently.
            unsafe {
                let base = libc::mmap(std::ptr::null_mut(), 3 * page, libc::PROT_NONE, libc::MAP_PRIVATE | libc::MAP_ANON, -1, 0);
                assert!(base != libc::MAP_FAILED, "cannot map a page for a secret: {}", std::io::Error::last_os_error());
                let data = (base as *mut u8).add(page);
                assert_eq!(libc::mprotect(data.cast(), page, libc::PROT_READ | libc::PROT_WRITE), 0);
                libc::mlock(data.cast(), page); // best effort: RLIMIT_MEMLOCK may refuse
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    libc::madvise(data.cast(), page, libc::MADV_DONTDUMP);
                    libc::madvise(data.cast(), page, libc::MADV_WIPEONFORK);
                }
                Pages { base: base as *mut u8, page }
            }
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
    }

    #[cfg(windows)]
    impl Pages {
        pub fn new() -> Pages {
            use crate::winapi::*;
            let page = page_size();
            // SAFETY: reserve and commit three inaccessible pages; open the middle one.
            unsafe {
                let base = VirtualAlloc(std::ptr::null_mut(), 3 * page, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
                assert!(!base.is_null(), "cannot allocate a page for a secret: {}", std::io::Error::last_os_error());
                let data = (base as *mut u8).add(page);
                let mut old = 0;
                assert!(VirtualProtect(data.cast(), page, PAGE_READWRITE, &mut old) != 0);
                VirtualLock(data.cast(), page); // best effort
                Pages { base: base as *mut u8 }
            }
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
            // SAFETY: unlock and free what new() allocated.
            unsafe {
                VirtualUnlock(self.data_ptr().cast(), page_size());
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
        pub fn new() -> Pages {
            Pages { data: Box::new(std::cell::UnsafeCell::new([0; 4096])) }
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

    /// Run `name` in a child test process with CHATTY_LOCKED_CHILD set; return its exit status.
    fn in_child(name: &str) -> std::process::ExitStatus {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env("CHATTY_LOCKED_CHILD", "1")
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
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
        assert_eq!(status.code(), Some(crate::integrity::TAMPER_EXIT));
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
