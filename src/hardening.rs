//! Best-effort protection of this process's memory (keys, passphrase).
//!
//! It narrows cheap attacks; it cannot stop malware running as you (see README).
//! Rust also wipes every secret from memory when it is dropped (see `crypto`),
//! which the Python version could not do, and the allocator wipes every block
//! freed (see `alloc`).

/// Set to `1` to unlock even while a debugger is attached (for debugging Chatty itself).
pub const ALLOW_DEBUGGER: &str = "CHATTY_ALLOW_DEBUGGER";

/// Keep secrets out of core dumps and away from same-user debuggers.
///
/// * `RLIMIT_CORE = 0`: a crash never writes keys or the passphrase to disk.
/// * Linux `prctl(PR_SET_DUMPABLE, 0)`, as ssh-agent does: other processes of
///   the same user can no longer ptrace this one or read its memory.
/// * macOS `ptrace(PT_DENY_ATTACH)`: debuggers can no longer attach (skipped
///   with `CHATTY_ALLOW_DEBUGGER=1`).
///
/// A silent no-op where the OS lacks an interface: nothing else depends on it.
/// A debugger attached *before* this call is caught by [`refuse_debugger`].
pub fn harden_process() {
    #[cfg(unix)]
    unix::harden(debugger_allowed());
}

fn debugger_allowed() -> bool {
    std::env::var_os(ALLOW_DEBUGGER).is_some_and(|v| v == "1")
}

/// Refuse to go on (to decrypt your identity) while another process traces
/// this one, e.g. Chatty started under a debugger or `strace`, which would see
/// the passphrase and keys. Linux only (elsewhere always Ok); `CHATTY_ALLOW_DEBUGGER=1`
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

    #[test]
    fn a_tracer_is_read_from_proc_status() {
        assert_eq!(super::tracer_in_status("Name:\tchatty\nTracerPid:\t0\nUid:\t1000\n"), None);
        assert_eq!(super::tracer_in_status("Name:\tchatty\nTracerPid:\t4242\n"), Some(4242));
        assert_eq!(super::tracer_in_status("Name:\tchatty\n"), None);
        assert_eq!(super::tracer_in_status("TracerPid:\tjunk\n"), None);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn unlocking_is_refused_under_a_debugger() {
        // Under a tracer (strace, if installed) the child must refuse.
        if std::env::var_os("CHATTY_TRACED_CHILD").is_some() {
            let refused = super::refuse_debugger().unwrap_err();
            assert!(refused.contains("tracing Chatty"), "{refused}");
            return;
        }
        // These tests normally run untraced: the check must then let them through.
        if super::tracer().is_none() && !super::debugger_allowed() {
            assert!(super::refuse_debugger().is_ok());
        }
        // strace may be missing, or refused ptrace (some containers): then there is nothing to test.
        let Some(strace) = which("strace").filter(|s| strace_works(s)) else { return };
        let status = std::process::Command::new(strace)
            .args(["-f", "-qq", "-e", "trace=none", "-o", "/dev/null"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "hardening::tests::unlocking_is_refused_under_a_debugger", "--nocapture"])
            .env("CHATTY_TRACED_CHILD", "1")
            .env_remove(super::ALLOW_DEBUGGER)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[cfg(target_os = "linux")]
    fn strace_works(strace: &std::path::Path) -> bool {
        std::process::Command::new(strace).args(["-qq", "-e", "trace=none", "-o", "/dev/null", "true"]).status().is_ok_and(|s| s.success())
    }

    #[cfg(target_os = "linux")]
    fn which(program: &str) -> Option<std::path::PathBuf> {
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path).map(|dir| dir.join(program)).find(|p| p.is_file())
    }

    #[test]
    fn the_stack_scrubber_runs() {
        super::scrub_stack();
    }
}
