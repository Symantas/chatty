//! Best-effort protection of this process's memory (keys, passphrase).
//!
//! It narrows cheap attacks; on its own it cannot stop malware running as you
//! (see docs/memory-protection.md). Two more layers sit on top: `integrity`
//! watches for tampering while Chatty runs, and the optional kernel guard
//! (`guard`) shuts other processes, administrator included, out of Chatty's
//! memory altogether. Rust also wipes every secret from memory when it is
//! dropped (see `crypto`), the allocator wipes every block freed (see `alloc`),
//! and the identity key lives in guarded memory (`locked`).

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;

/// Set to `1` to debug a Chatty built with `--features debugging`: unlocking under a debugger is then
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
///   low-integrity files, and DLLs come from System32 first. From then on only
///   DLLs signed by Microsoft load (a rule Windows checks by itself; skipped
///   with `CHATTY_ALLOW_DEBUGGING=1`), and Chatty's threads are closed to other
///   programs like the process ([`protect_threads`]). A crash report
///   (Windows Error Reporting) is asked to leave out Chatty's heap.
/// * macOS `ptrace(PT_DENY_ATTACH)`: debuggers can no longer attach (skipped
///   with `CHATTY_ALLOW_DEBUGGING=1`).
///
/// Silent no-ops where the OS lacks an interface: nothing else depends on them.
/// But if the system will not keep the keys out of its swap file, this says so.
/// A debugger attached *before* this call is caught by [`refuse_debugger`].
pub fn harden_process() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        crate::integrity::prepare(); // before the process becomes undumpable
        #[cfg(unix)]
        unix::harden(debugger_allowed());
        #[cfg(windows)]
        windows::harden(debugger_allowed());
        crate::guard::hold(); // the kernel guard, if loaded: nobody removes it under us
        let _ = crate::locked::reserve(); // [`refuse_debugger`] asks again, and says why not
        crate::integrity::start();
        if let Some(risk) = crate::locked::swap_risk() {
            // Before any full-screen page. Not eprintln, which panics if nobody can hear it.
            let _ = writeln!(std::io::stderr(), "Warning: {risk}");
        }
    });
}

/// Close Chatty's threads to other programs of yours: without this, one could
/// stop a thread and make it run something else (`SetThreadContext`), although
/// the process itself is closed to it. Windows gives each new thread an open
/// access list, so the watchdog calls this every time it looks. Does nothing
/// on other systems, where threads are not opened separately.
pub(crate) fn protect_threads() {
    #[cfg(windows)]
    if !debugger_allowed() {
        windows::protect_threads();
    }
}

fn debugger_allowed() -> bool {
    crate::integrity::allow_debugging()
}

/// Whether this process may unlock keys only while its watchdog works.
static WATCHDOG_NEEDED: AtomicBool = AtomicBool::new(false);

/// From now on, [`refuse_debugger`] also refuses while the tamper watchdog does
/// not work. The `chatty` command says so before anything else; a program that
/// uses this library without [`harden_process`] has no watchdog.
pub fn require_watchdog() {
    WATCHDOG_NEEDED.store(true, Ordering::SeqCst);
}

/// Refuse to go on (to decrypt your identity) while something could read the
/// passphrase and keys: another process that traces this one, e.g. Chatty
/// started under a debugger or `strace` (Linux only), or a known memory tool that
/// runs. Also while the watchdog does not work or the keys would get no hidden memory, after [`require_watchdog`].
/// `CHATTY_ALLOW_DEBUGGING=1` allows it all, in a build for debugging.
pub fn refuse_debugger() -> Result<(), String> {
    if debugger_allowed() {
        return Ok(());
    }
    if let Some(pid) = tracer() {
        return Err(format!("another program (process {pid}) is tracing Chatty and could read your keys; not unlocking"));
    }
    if WATCHDOG_NEEDED.load(Ordering::SeqCst) {
        crate::integrity::working().map_err(|why| {
            format!(
                "Chatty's watchdog, which notices programs that go for your keys, does not work: {why}. Your keys stay locked. \
                 Close Chatty and open it again; if that does not help, restart the computer"
            )
        })?;
        closed().map_err(|why| format!("Chatty's memory is not closed to other programs: {why}. Your keys stay locked"))?;
        crate::locked::reserve().map_err(|why| format!("{why}. Your keys stay locked"))?;
        if let Some(tools) = crate::integrity::tools_running() {
            return Err(format!("{tools}. Your keys stay locked until you close it"));
        }
    }
    Ok(())
}

/// Whether the system says that [`harden_process`] did its work, or what is still open. It asks a
/// second way than it was set, where there is one: what set it could have been told anything.
pub fn closed() -> Result<(), String> {
    #[cfg(unix)]
    return unix::closed();
    #[cfg(windows)]
    return windows::closed(debugger_allowed());
}

/// The process tracing this one, if any (Linux: `TracerPid` of each thread, as
/// a debugger attaches to threads one by one, and one is enough to read all memory).
pub fn tracer() -> Option<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // A thread that ends meanwhile has no status to read any more: on to the next.
        let threads = std::fs::read_dir("/proc/self/task").into_iter().flatten().flatten().map(|thread| thread.path().join("status"));
        threads.chain(["/proc/self/status".into()]).find_map(|status| tracer_in_status(&std::fs::read_to_string(status).ok()?))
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

    pub fn closed() -> Result<(), String> {
        let mut cores = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
        // SAFETY: getrlimit writes into a valid rlimit.
        if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut cores) } != 0 || cores.rlim_max != 0 {
            return Err("a crash could write it to a file".into());
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: PR_GET_DUMPABLE takes no arguments, and returns a plain number.
            let open = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0;
            // What the kernel does with it: the files of a closed process are not its user's.
            let owner = std::fs::metadata("/proc/self/stat").map(|info| std::os::unix::fs::MetadataExt::uid(&info));
            if open || (euid() != 0 && owner.is_ok_and(|owner| owner == euid())) {
                return Err("the system did not close it".into());
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use crate::winapi::*;
    use std::ptr::{null, null_mut};

    /// Everyone, the owner included (OW limits the owner's implicit rights,
    /// WRITE_DAC among them, so it cannot undo this): SYNCHRONIZE,
    /// PROCESS_QUERY_LIMITED_INFORMATION and PROCESS_TERMINATE only.
    /// SYSTEM keeps full access. Protected: no inherited entries.
    const PROCESS_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x101001;;;OW)(A;;0x101001;;;WD)";

    /// The same for a thread: SYNCHRONIZE, THREAD_QUERY_INFORMATION (the
    /// watchdog asks where each thread started) and its LIMITED form.
    const THREAD_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x100840;;;OW)(A;;0x100840;;;WD)";

    pub fn harden(debugger_allowed: bool) {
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
            SetProcessMitigationPolicy(ProcessDynamicCodePolicy, (&on as *const u32).cast(), 4);
            SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, (&on as *const u32).cast(), 4);
            SetProcessMitigationPolicy(ProcessImageLoadPolicy, (&image_load as *const u32).cast(), 4);
            if !debugger_allowed {
                // MicrosoftSignedOnly. DLLs already loaded stay; Chatty itself needs no signature.
                SetProcessMitigationPolicy(ProcessSignaturePolicy, (&on as *const u32).cast(), 4);
            }
        }
        if !debugger_allowed {
            protect_threads();
        }
    }

    pub fn closed(debugger_allowed: bool) -> Result<(), String> {
        let mut rules = vec![
            (ProcessDynamicCodePolicy, 1u32, "new code"),
            (ProcessExtensionPointDisablePolicy, 1, "hooks"),
            (ProcessImageLoadPolicy, 0b111, "libraries from elsewhere"),
        ];
        if !debugger_allowed {
            rules.push((ProcessSignaturePolicy, 1, "unsigned libraries"));
        }
        for (policy, needed, what) in rules {
            let mut set = 0u32;
            // SAFETY: each policy is a single DWORD of flags, written by pointer with its size.
            let read = unsafe { GetProcessMitigationPolicy(GetCurrentProcess(), policy, (&mut set as *mut u32).cast(), 4) };
            if read == 0 || set & needed != needed {
                return Err(format!("Windows does not keep {what} out"));
            }
        }
        if opens_as_another_program() {
            return Err("other programs may still open it".into());
        }
        Ok(())
    }

    /// Whether an ordinary program of yours can open this process to read it: the access list counts for
    /// Chatty itself, too. Tried without the rights that lead past every access list, which an
    /// administrator's terminal may have turned on, and only on this thread.
    fn opens_as_another_program() -> bool {
        let mut token = null_mut();
        // SAFETY: this thread gets a copy of our own token, whose rights are turned off, and gives it back;
        // the process is opened by its id, and both handles are closed.
        unsafe {
            let alone = ImpersonateSelf(SecurityImpersonation) != 0;
            if alone && OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES, 1, &mut token) != 0 {
                AdjustTokenPrivileges(Owned(token).0, 1, null(), 0, null_mut(), null_mut());
            }
            let opens = Owned(OpenProcess(PROCESS_VM_READ, 0, std::process::id())).is_open();
            if alone {
                RevertToSelf();
            }
            opens
        }
    }

    /// Our threads, by id.
    pub fn threads() -> Vec<u32> {
        let own = std::process::id();
        let mut found = Vec::new();
        // SAFETY: a thread snapshot, walked with a correctly sized entry.
        unsafe {
            let snapshot = Owned(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
            if !snapshot.is_open() {
                return found;
            }
            let mut entry = THREADENTRY32 { dwSize: std::mem::size_of::<THREADENTRY32>() as u32, ..Default::default() };
            let mut more = Thread32First(snapshot.0, &mut entry);
            while more != 0 {
                if entry.th32OwnerProcessID == own {
                    found.push(entry.th32ThreadID);
                }
                more = Thread32Next(snapshot.0, &mut entry);
            }
        }
        found
    }

    pub fn protect_threads() {
        let sddl = wide(THREAD_SDDL);
        let mut descriptor = null_mut();
        // SAFETY: a NUL-terminated SDDL string in, a LocalAlloc'd descriptor out, freed
        // below; each thread of ours is opened only to set its access list, then closed.
        // One closed earlier refuses WRITE_DAC, and needs nothing.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut()) == 0 {
                return;
            }
            for id in threads() {
                let thread = Owned(OpenThread(WRITE_DAC, 0, id));
                if thread.is_open() {
                    SetKernelObjectSecurity(thread.0, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, descriptor);
                }
            }
            LocalFree(descriptor);
        }
    }

    fn restrict_access() {
        let sddl = wide(PROCESS_SDDL);
        let mut descriptor = null_mut();
        // SAFETY: a NUL-terminated SDDL string in; a LocalAlloc'd descriptor out, freed below.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut()) == 0 {
                return;
            }
            let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
            if GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) != 0 && present != 0 {
                SetSecurityInfo(
                    GetCurrentProcess(),
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    dacl,
                    null_mut(),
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

    /// Run test `name` again in a process of its own, where it hardens itself.
    #[cfg(windows)]
    fn in_child(name: &str) {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("hardening::tests::{name}"), "--nocapture", "--test-threads=1"])
            .env("CHATTY_HARDENING_CHILD", "1")
            .env_remove(super::ALLOW_DEBUGGER)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn other_programs_cannot_take_over_chattys_threads() {
        use crate::winapi::*;
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::Security::{AdjustTokenPrivileges, TOKEN_ADJUST_PRIVILEGES};
        use windows_sys::Win32::System::Threading::THREAD_SET_CONTEXT;
        if std::env::var_os("CHATTY_HARDENING_CHILD").is_none() {
            return in_child("other_programs_cannot_take_over_chattys_threads");
        }
        // SAFETY: opens one of our threads and closes it again.
        let opens = |id: u32, access: u32| Owned(unsafe { OpenThread(access, 0, id) }).is_open();
        // Without the right that lets an administrator past every access list, as an ordinary program.
        let mut token = null_mut();
        // SAFETY: our own token, with all privileges turned off, then closed.
        unsafe {
            assert_ne!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &mut token), 0);
            let token = Owned(token);
            assert_ne!(AdjustTokenPrivileges(token.0, 1, null(), 0, null_mut(), null_mut()), 0);
        }
        assert!(super::windows::threads().iter().all(|&id| opens(id, THREAD_SET_CONTEXT)), "open to begin with");
        super::harden_process();
        super::protect_threads(); // the watchdog's own thread, too
        let threads = super::windows::threads();
        assert!(threads.len() >= 2);
        for id in threads {
            assert!(!opens(id, THREAD_SET_CONTEXT) && !opens(id, WRITE_DAC), "thread {id} can be taken over");
            assert!(opens(id, THREAD_QUERY_INFORMATION), "the watchdog cannot look at thread {id}");
        }
    }

    #[test]
    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn only_dlls_signed_by_microsoft_load_once_hardened() {
        if std::env::var_os("CHATTY_HARDENING_CHILD").is_none() {
            return in_child("only_dlls_signed_by_microsoft_load_once_hardened");
        }
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
        // SAFETY: loads a copy of a small system DLL, and lets it go again.
        let loads = |path: &std::path::Path| unsafe {
            let module = LoadLibraryW(crate::winapi::wide(path.to_str().unwrap()).as_ptr());
            !module.is_null() && FreeLibrary(module) != 0
        };
        // A system DLL with one letter changed in the text every program file
        // begins with: it works as before, but its signature no longer fits.
        let system = std::path::PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32");
        let mut bytes = std::fs::read(system.join("version.dll")).unwrap();
        let text = b"This program cannot";
        let at = bytes.windows(text.len()).position(|w| w == text).unwrap();
        bytes[at] = b't';
        let dir = tempfile::tempdir().unwrap();
        let (before, after) = (dir.path().join("chatty-test-a.dll"), dir.path().join("chatty-test-b.dll"));
        std::fs::write(&before, &bytes).unwrap();
        std::fs::write(&after, &bytes).unwrap();
        assert!(loads(&before), "the changed DLL does not load even without the rule");
        super::harden_process();
        assert!(!loads(&after), "an unsigned DLL was loaded into Chatty");
        assert!(loads(&system.join("msimg32.dll")), "Windows' own DLLs no longer load");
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

    /// A debugger need not attach to the first thread.
    #[test]
    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn a_tracer_of_any_thread_is_found() {
        if std::env::var_os("CHATTY_HARDENING_CHILD").is_none() {
            // In a process of its own: other tests must not see the tracer.
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "hardening::tests::a_tracer_of_any_thread_is_found", "--nocapture"])
                .env("CHATTY_HARDENING_CHILD", "1")
                .env_remove(super::ALLOW_DEBUGGER)
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        assert_eq!(super::tracer(), None);
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // SAFETY: gettid has no side effects; the second call lets any process trace this one (Yama).
            tell.send(unsafe {
                libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);
                libc::gettid()
            })
            .unwrap();
            std::thread::sleep(std::time::Duration::from_secs(60));
        });
        let thread = told.recv().unwrap();
        let (mut ready, mut done) = ([0; 2], [0; 2]);
        // SAFETY: two pipes; after fork only async-signal-safe calls. The child attaches to that
        // one thread, says so, and stays until the parent closes the other pipe.
        let tracer = unsafe {
            assert_eq!(libc::pipe(ready.as_mut_ptr()) | libc::pipe(done.as_mut_ptr()), 0);
            let pid = libc::fork();
            if pid == 0 {
                libc::close(done[1]);
                let attached = u8::from(libc::ptrace(libc::PTRACE_SEIZE, thread, 0usize, 0usize) == 0);
                libc::write(ready[1], (&raw const attached).cast(), 1);
                let mut end = 0u8;
                libc::read(done[0], (&raw mut end).cast(), 1);
                libc::_exit(0);
            }
            pid
        };
        let mut attached = 0u8;
        // SAFETY: reads one byte into `attached`.
        assert_eq!(unsafe { libc::read(ready[0], (&raw mut attached).cast(), 1) }, 1);
        let (found, refused) = (super::tracer(), super::refuse_debugger());
        // SAFETY: lets the child end, and waits for it.
        unsafe {
            libc::close(done[1]);
            libc::waitpid(tracer, std::ptr::null_mut(), 0);
        }
        if attached == 0 {
            eprintln!("skipped: no ptrace here");
            return;
        }
        assert_eq!(found, Some(tracer as u32));
        assert!(refused.is_err());
        assert_eq!(super::tracer(), None);
    }

    #[test]
    fn the_stack_scrubber_runs() {
        super::scrub_stack();
    }
}
