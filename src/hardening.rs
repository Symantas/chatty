// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Best-effort protection of this process's memory (keys, passphrase).
//!
//! It narrows cheap attacks; it cannot stop malware running as you (see README).
//! Rust also wipes every secret from memory when it is dropped (see `crypto`),
//! which the Python version could not do.

/// Keep secrets out of core dumps and away from same-user debuggers.
///
/// * `RLIMIT_CORE = 0`: a crash never writes keys or the passphrase to disk.
/// * Linux `prctl(PR_SET_DUMPABLE, 0)`, as ssh-agent does: other processes of
///   the same user can no longer ptrace this one or read its memory.
///
/// A silent no-op where the OS lacks either interface: nothing else depends on it.
pub fn harden_process() {
    #[cfg(unix)]
    unix::harden();
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod unix {
    pub fn harden() {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: setrlimit reads a valid, initialised rlimit; failure is ignored.
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &none);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        // SAFETY: PR_SET_DUMPABLE takes plain integer arguments; failure is ignored.
        unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn the_process_writes_no_core_dumps_and_cannot_be_traced() {
        // Run in a child, so the test process itself stays debuggable.
        if std::env::var_os("CHATTY_HARDENING_CHILD").is_some() {
            super::harden_process();
            let mut limit = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
            // SAFETY: getrlimit and prctl write into / return plain values.
            let dumpable = unsafe {
                libc::getrlimit(libc::RLIMIT_CORE, &mut limit);
                libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0)
            };
            assert_eq!((limit.rlim_cur, limit.rlim_max, dumpable), (0, 0, 0));
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "hardening::tests::the_process_writes_no_core_dumps_and_cannot_be_traced", "--nocapture"])
            .env("CHATTY_HARDENING_CHILD", "1")
            .status()
            .unwrap();
        assert!(status.success());
    }
}
