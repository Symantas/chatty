//! Best-effort protection of this process's memory (keys, passphrase).
//!
//! It narrows cheap attacks; on its own it cannot stop malware running as you
//! (see README). Two more layers sit on top: `integrity` watches for tampering
//! while Chatty runs, and the optional kernel guard (`guard`) shuts other
//! processes, administrator included, out of Chatty's memory altogether.
//! Rust also wipes every secret from memory when it is dropped (see `crypto`),
//! the allocator wipes every block freed (see `alloc`), and the identity key
//! lives in guarded memory (`locked`).

use std::sync::Once;

/// Set to `1` to debug Chatty on purpose: unlocking under a debugger is then
/// allowed, macOS lets debuggers attach, and the watchdog skips its debugger,
/// tool and code checks. The same switch as [`crate::integrity::ALLOW_DEBUGGING`].
pub const ALLOW_DEBUGGER: &str = crate::integrity::ALLOW_DEBUGGING;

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
///   low-integrity files, and DLLs come from System32 first. A crash report
///   (Windows Error Reporting) is asked to leave out Chatty's heap.
/// * macOS `ptrace(PT_DENY_ATTACH)`: debuggers can no longer attach (skipped
///   with `CHATTY_ALLOW_DEBUGGING=1`).
///
/// Silent no-ops where the OS lacks an interface: nothing else depends on them.
/// A debugger attached *before* this call is caught by [`refuse_debugger`].
pub fn harden_process() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        crate::integrity::prepare(); // before the process becomes undumpable
        #[cfg(unix)]
        unix::harden(debugger_allowed());
        #[cfg(windows)]
        windows::harden();
        crate::integrity::start();
    });
}

fn debugger_allowed() -> bool {
    std::env::var_os(ALLOW_DEBUGGER).is_some_and(|v| v == "1")
}

/// Refuse to go on (to decrypt your identity) while another process traces
/// this one, e.g. Chatty started under a debugger or `strace`, which would see
/// the passphrase and keys. Linux only (elsewhere always Ok); `CHATTY_ALLOW_DEBUGGING=1`
/// allows it.
pub fn refuse_debugger() -> Result<(), String> {
    if debugger_allowed() {
        return Ok(());
    }
    match tracer() {
        Some(pid) => Err(format!(
            "another program (process {pid}) is tracing Chatty and could read your keys; not unlocking. \
             To debug Chatty on purpose, set {ALLOW_DEBUGGER}=1"
        )),
        None => Ok(()),
    }
}

/// The process tracing this one, if any (Linux: `TracerPid` in /proc/self/status).
pub fn tracer() -> Option<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        tracer_in_status(&status)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

/// `TracerPid` from the text of /proc/<pid>/status; 0 or missing means none.
#[cfg_attr(not(any(target_os = "linux", target_os = "android", test)), allow(dead_code))]
fn tracer_in_status(status: &str) -> Option<u32> {
    let value = status.lines().find_map(|line| line.strip_prefix("TracerPid:"))?;
    value.trim().parse().ok().filter(|&pid| pid != 0)
}

/// Overwrite the next 64 KiB of the stack below the caller with zeros.
///
/// Call it right after a function that kept secrets in local variables
/// returns (deriving a key from the passphrase, decrypting the identity):
/// their copies are left on the stack below the caller, where the next deep
/// call would only partly overwrite them.
#[inline(never)]
pub fn scrub_stack() {
    let mut area = [0u8; 64 * 1024];
    // The compiler must assume black_box reads the zeros, so it keeps writing them.
    std::hint::black_box(&mut area);
}

/// The user this process acts as (its effective user id).
#[cfg(unix)]
pub fn euid() -> u32 {
    unix::euid()
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod unix {
    pub fn euid() -> u32 {
        // SAFETY: geteuid takes no arguments and cannot fail.
        unsafe { libc::geteuid() }
    }

    pub fn harden(debugger_allowed: bool) {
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
        #[cfg(target_os = "macos")]
        if !debugger_allowed {
            // SAFETY: PT_DENY_ATTACH takes no address or data (null and 0); failure is ignored.
            unsafe {
                libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
            }
        }
        let _ = debugger_allowed;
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
        // SAFETY: plain flags; both only change what Windows does if Chatty crashes.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
            WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
        }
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

    #[test]
    fn a_tracer_is_read_from_proc_status() {
        assert_eq!(super::tracer_in_status("Name:\tchatty\nTracerPid:\t0\nUid:\t1000\n"), None);
        assert_eq!(super::tracer_in_status("Name:\tchatty\nTracerPid:\t4242\n"), Some(4242));
        assert_eq!(super::tracer_in_status("Name:\tchatty\n"), None);
        assert_eq!(super::tracer_in_status("TracerPid:\tjunk\n"), None);
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn unlocking_is_refused_under_a_debugger() {
        const CHILD: &str = "CHATTY_TRACED_CHILD";
        const NO_PTRACE: i32 = 77;
        // Traced by the test process (below), as `gdb chatty` or `strace chatty` would.
        if std::env::var_os(CHILD).is_some() {
            let refused = super::refuse_debugger().unwrap_err();
            assert!(refused.contains("tracing Chatty"), "{refused}");
            return;
        }
        // These tests normally run untraced: the check must then let them through.
        if super::tracer().is_none() && !super::debugger_allowed() {
            assert!(super::refuse_debugger().is_ok());
        }
        // Not strace: it is a known tool (`integrity`), and every Chatty hardening
        // in another test at the same time would stop on seeing it run.
        let exe = std::ffi::CString::new(std::env::current_exe().unwrap().into_os_string().into_encoded_bytes()).unwrap();
        let args: Vec<std::ffi::CString> =
            [exe.to_str().unwrap(), "--exact", "hardening::tests::unlocking_is_refused_under_a_debugger", "--nocapture"]
                .iter()
                .map(|a| std::ffi::CString::new(*a).unwrap())
                .collect();
        let mut argv: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
        argv.push(std::ptr::null());
        let env = std::ffi::CString::new(format!("{CHILD}=1")).unwrap();
        let envp = [env.as_ptr(), std::ptr::null()];
        // SAFETY: after fork only async-signal-safe calls (ptrace, execve, _exit);
        // the parent then waits for the child and lets it run on every stop.
        let status = unsafe {
            let pid = libc::fork();
            if pid == 0 {
                if libc::ptrace(libc::PTRACE_TRACEME, 0, 0usize, 0usize) != 0 {
                    libc::_exit(NO_PTRACE);
                }
                libc::execve(exe.as_ptr(), argv.as_ptr(), envp.as_ptr());
                libc::_exit(127);
            }
            let mut status = 0;
            loop {
                libc::waitpid(pid, &mut status, 0);
                if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    break status;
                }
                let signal = libc::WSTOPSIG(status);
                libc::ptrace(libc::PTRACE_CONT, pid, 0usize, if signal == libc::SIGTRAP { 0 } else { signal } as usize);
            }
        };
        assert!(libc::WIFEXITED(status), "status {status:#x}");
        let code = libc::WEXITSTATUS(status);
        // ptrace refused (some containers): nothing to test.
        assert!(code == 0 || code == NO_PTRACE, "the traced child failed with {code}");
    }

    #[test]
    fn the_stack_scrubber_runs() {
        super::scrub_stack();
    }
}
