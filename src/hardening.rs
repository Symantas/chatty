//! Best-effort protection of this process's memory (keys, passphrase).
//!
//! It narrows cheap attacks; on its own it cannot stop malware running as you
//! (see README). Two more layers sit on top: `integrity` watches for tampering
//! while Chatty runs, and the optional kernel guard (`guard`) shuts other
//! processes, administrator included, out of Chatty's memory altogether.
//! Rust also wipes every secret from memory when it is dropped (see `crypto`),
//! and the identity key lives in guarded memory (`locked`).

use std::sync::Once;

/// Keep secrets out of core dumps and away from same-user debuggers, and start
/// the tamper watchdog. Every command that handles secrets calls this first;
/// it does its work once per process.
///
/// * `RLIMIT_CORE = 0`: a crash never writes keys or the passphrase to disk.
/// * Linux `prctl(PR_SET_DUMPABLE, 0)`, as ssh-agent does: other processes of
///   the same user can no longer ptrace this one or read its memory.
/// * Windows: other processes of the same user may no longer open this one to
///   read or write its memory, inject a thread or duplicate its handles (the
///   process's access list allows them only to see, wait for and end it, as
///   KeePassXC does); no code may be generated at run time (Arbitrary Code
///   Guard), no AppInit or hook DLLs loaded, no DLLs from network shares or
///   low-integrity files, and DLLs come from System32 first.
///
/// Silent no-ops where the OS lacks an interface: nothing else depends on them.
pub fn harden_process() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        crate::integrity::prepare(); // before the process becomes undumpable
        #[cfg(unix)]
        unix::harden();
        #[cfg(windows)]
        windows::harden();
        crate::integrity::start();
    });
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

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use crate::winapi::*;
    use std::ffi::c_void;

    /// Everyone, the owner included (OW limits the owner's implicit rights,
    /// WRITE_DAC among them, so it cannot undo this): SYNCHRONIZE,
    /// PROCESS_QUERY_LIMITED_INFORMATION and PROCESS_TERMINATE only.
    /// SYSTEM keeps full access. Protected: no inherited entries.
    const PROCESS_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x101001;;;OW)(A;;0x101001;;;WD)";

    pub fn harden() {
        restrict_access();
        let on: u32 = 1;
        let image_load: u32 = 0b111; // NoRemoteImages, NoLowMandatoryLabelImages, PreferSystem32Images
                                     // SAFETY: each policy is a single DWORD of flags, passed by pointer with its size.
        unsafe {
            SetProcessMitigationPolicy(PROCESS_DYNAMIC_CODE_POLICY, (&on as *const u32).cast(), 4);
            SetProcessMitigationPolicy(PROCESS_EXTENSION_POINT_DISABLE_POLICY, (&on as *const u32).cast(), 4);
            SetProcessMitigationPolicy(PROCESS_IMAGE_LOAD_POLICY, (&image_load as *const u32).cast(), 4);
        }
    }

    fn restrict_access() {
        let sddl = wide(PROCESS_SDDL);
        let mut descriptor: *mut c_void = std::ptr::null_mut();
        // SAFETY: a NUL-terminated SDDL string in; a LocalAlloc'd descriptor out, freed below.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, std::ptr::null_mut())
                == 0
            {
                return;
            }
            let (mut present, mut defaulted, mut dacl) = (0, 0, std::ptr::null_mut());
            if GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) != 0 && present != 0 {
                SetSecurityInfo(
                    GetCurrentProcess(),
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    dacl,
                    std::ptr::null_mut(),
                );
            }
            LocalFree(descriptor);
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
            assert!(crate::integrity::watching(), "the watchdog did not start");
            assert!(crate::integrity::code_regions() > 0, "the watchdog has no code to check");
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
