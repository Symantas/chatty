// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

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
///   programs like the process, new ones from the moment they start. A crash report
///   (Windows Error Reporting) is asked to leave out Chatty's heap. Most of this
///   is so from the first instruction, if the starter made this process ([`crate::starter`]).
/// * macOS `ptrace(PT_DENY_ATTACH)`: debuggers can no longer attach (skipped
///   with `CHATTY_ALLOW_DEBUGGING=1`).
///
/// Silent no-ops where the OS lacks an interface: nothing else depends on them.
/// But if the system will not keep the keys out of its swap file, this says so.
/// A debugger attached *before* this call is caught by [`refuse_debugger`].
pub fn harden_process() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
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

/// The same for a part of Chatty that holds none of your keys (see [`crate::parts`]): it closes itself, and
/// watches its own code. The key holder looks at everything else, and tells you. `limit` comes before its
/// first thread, and after what it may not ask any more.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn harden_part(limit: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    #[cfg(unix)]
    unix::harden(debugger_allowed());
    #[cfg(windows)]
    windows::harden(debugger_allowed());
    limit()?;
    crate::integrity::watch_only_itself();
    crate::integrity::start();
    crate::integrity::working()?;
    closed()
}

/// Whether the starter made this process.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn has_starter() -> bool {
    #[cfg(windows)]
    return crate::starter::was_asked();
    #[cfg(not(windows))]
    CLOSED_BY_STARTER.load(Ordering::SeqCst)
}

/// Close Chatty's threads to other programs of yours: without this, one could
/// stop a thread and make it run something else (`SetThreadContext`), although
/// the process itself is closed to it. New threads are born closed once Chatty is
/// hardened; this is for those from before, and the watchdog calls it every time it
/// looks, in case one was not. Does nothing on other systems, where threads are not
/// opened separately.
pub(crate) fn protect_threads() {
    #[cfg(windows)]
    if !debugger_allowed() {
        windows::protect_threads();
    }
}

/// Start a program. What also runs on Windows does it in no other way (`Command::spawn`, `status`, `output`): there
/// that would close the program's own token to it, along with what Chatty makes for itself.
pub(crate) fn spawn(command: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    #[cfg(windows)]
    return windows::spawn(command);
    #[cfg(not(windows))]
    command.spawn()
}

/// Start a program that gets secrets of yours, Tor: on Windows your other programs can open it for a
/// moment, and then no more. (Not what it starts in turn.) Elsewhere this is [`spawn`].
#[cfg_attr(target_os = "linux", allow(dead_code))] // (there Chatty runs Tor from sealed memory)
pub(crate) fn spawn_closed(command: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    let child = spawn(command)?;
    #[cfg(windows)]
    windows::close_child(&child);
    Ok(child)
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
    if let Some(pid) = tracer()? {
        return Err(format!("another program (process {pid}) is tracing Chatty and could read your keys; not unlocking"));
    }
    if WATCHDOG_NEEDED.load(Ordering::SeqCst) {
        closed_from_start()?;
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

/// Whether the starter closed this process before its first instruction.
#[cfg(target_os = "linux")]
static CLOSED_BY_STARTER: AtomicBool = AtomicBool::new(false);
/// Whether it was open all the same when Chatty closed it once more. Chatty itself never opens it.
#[cfg(target_os = "linux")]
static OPENED: AtomicBool = AtomicBool::new(false);

/// The starter closed this process before its first instruction: see whether it stays so.
#[cfg(target_os = "linux")]
pub(crate) fn closed_by_starter() {
    CLOSED_BY_STARTER.store(true, Ordering::SeqCst);
    look_whether_opened();
}

/// To be called before Chatty closes itself again, which would hide it.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn look_whether_opened() {
    // SAFETY: PR_GET_DUMPABLE takes no arguments, and returns a plain number.
    if CLOSED_BY_STARTER.load(Ordering::SeqCst) && unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        OPENED.store(true, Ordering::SeqCst);
    }
}

/// Whether nobody could get into this Chatty as it started, or how it was open. Where its layers can't
/// say (a program that isn't locked, on Linux), that is no error: `chatty guard` names the missing one.
pub fn closed_from_start() -> Result<(), String> {
    if debugger_allowed() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if euid() != 0 && crate::lockdown::running_locked() && !crate::lockdown::sums::born_closed() {
        // Linux closes a program that its user can't read. One that was locked by an older Chatty can still be read.
        let locked = crate::lockdown::program();
        if locked.is_some_and(|program| crate::lockdown::sums::check(&program).is_ok()) {
            // Set to 1, a setting for debugging, Linux closes no program from the start.
            let setting = std::fs::read_to_string("/proc/sys/fs/suid_dumpable").unwrap_or_default();
            let what_to_do = match setting.trim() {
                "1" => "This system is set to leave programs open (fs.suid_dumpable is 1). To correct that: sudo sysctl fs.suid_dumpable=0",
                _ => "That happens if it was locked only since, or if something unusual started it. Close Chatty and open it again",
            };
            return Err(format!("Chatty was open to your other programs as it started. Your keys stay locked. {what_to_do}"));
        }
    }
    #[cfg(target_os = "linux")]
    if OPENED.load(Ordering::SeqCst) {
        return Err("another program opened Chatty as it started. Your keys stay locked. Close Chatty and open it again".into());
    }
    if let Some(why) = crate::starter::failed() {
        return Err(format!(
            "Chatty was open to other programs as it started: {why}. Your keys stay locked. Close Chatty and open it again; \
             if that does not help, a security program may be keeping Chatty from starting its second process"
        ));
    }
    Ok(())
}

/// The process tracing this one, if any (Linux: `TracerPid` of each thread, as
/// a debugger attaches to threads one by one, and one is enough to read all memory).
pub fn tracer() -> Result<Option<u32>, String> {
    #[cfg(target_os = "linux")]
    {
        use crate::integrity::proc;
        let cannot = |e: std::io::Error| format!("Chatty can't tell whether another program is tracing it ({e})");
        let status = proc::read("/proc/self/status").map_err(cannot)?;
        let threads = proc::list("/proc/self/task").map_err(cannot)?.into_iter();
        // (A thread that ends meanwhile has no status to read any more.)
        let others = threads.filter_map(|thread| proc::read(format!("/proc/self/task/{thread}/status")).ok());
        Ok(std::iter::once(status).chain(others).find_map(|status| tracer_in_status(&status)))
    }
    #[cfg(target_os = "android")]
    {
        Ok(tracer_in_status(&std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        Ok(None)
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
/// call would only partly overwrite them. What is left in the large registers
/// goes too: a halted thread shows them, and the next call may save them.
#[inline(never)]
pub fn scrub_stack() {
    clear_registers();
    let mut area = [0u8; 64 * 1024];
    // The compiler must assume black_box reads the zeros, so it keeps writing them.
    std::hint::black_box(&mut area);
}

/// Zero the vector registers of this thread, and the others that a caller doesn't count on. Whatever copies or
/// encrypts goes through them.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
#[inline(never)]
fn clear_registers() {
    use std::arch::{asm, is_x86_feature_detected};
    if is_x86_feature_detected!("avx") {
        // SAFETY: the processor has the instruction, and "sysv64" names all of these registers as changed, also where the
        // system's own rules would have some of them kept.
        unsafe { asm!("vzeroall", clobber_abi("sysv64"), options(nomem, nostack)) };
    } else {
        // SAFETY: as above; every x86-64 processor has these.
        unsafe {
            asm!(
                "xorps xmm0, xmm0",
                "xorps xmm1, xmm1",
                "xorps xmm2, xmm2",
                "xorps xmm3, xmm3",
                "xorps xmm4, xmm4",
                "xorps xmm5, xmm5",
                "xorps xmm6, xmm6",
                "xorps xmm7, xmm7",
                "xorps xmm8, xmm8",
                "xorps xmm9, xmm9",
                "xorps xmm10, xmm10",
                "xorps xmm11, xmm11",
                "xorps xmm12, xmm12",
                "xorps xmm13, xmm13",
                "xorps xmm14, xmm14",
                "xorps xmm15, xmm15",
                clobber_abi("sysv64"),
                options(nomem, nostack)
            )
        };
    }
    if is_x86_feature_detected!("avx512f") {
        // SAFETY: as above. These sixteen exist only with AVX-512, and `vzeroall` leaves them.
        unsafe {
            asm!(
                "vpxorq zmm16, zmm16, zmm16",
                "vpxorq zmm17, zmm17, zmm17",
                "vpxorq zmm18, zmm18, zmm18",
                "vpxorq zmm19, zmm19, zmm19",
                "vpxorq zmm20, zmm20, zmm20",
                "vpxorq zmm21, zmm21, zmm21",
                "vpxorq zmm22, zmm22, zmm22",
                "vpxorq zmm23, zmm23, zmm23",
                "vpxorq zmm24, zmm24, zmm24",
                "vpxorq zmm25, zmm25, zmm25",
                "vpxorq zmm26, zmm26, zmm26",
                "vpxorq zmm27, zmm27, zmm27",
                "vpxorq zmm28, zmm28, zmm28",
                "vpxorq zmm29, zmm29, zmm29",
                "vpxorq zmm30, zmm30, zmm30",
                "vpxorq zmm31, zmm31, zmm31",
                clobber_abi("sysv64"),
                options(nomem, nostack)
            )
        };
    }
    // The small ones that a caller doesn't count on: two of them hold half a key.
    // SAFETY: "sysv64" names all of them as changed, and the flags are not said to be kept.
    unsafe {
        asm!(
            "xor eax, eax",
            "xor ecx, ecx",
            "xor edx, edx",
            "xor esi, esi",
            "xor edi, edi",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            clobber_abi("sysv64"),
            options(nomem, nostack)
        )
    };
}

/// See above.
#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
#[inline(never)]
fn clear_registers() {
    // SAFETY: every such processor that Chatty is built for has these registers, and "C" names all of them as changed.
    unsafe {
        std::arch::asm!(
            "mov x0, xzr",
            "mov x1, xzr",
            "mov x2, xzr",
            "mov x3, xzr",
            "mov x4, xzr",
            "mov x5, xzr",
            "mov x6, xzr",
            "mov x7, xzr",
            "mov x8, xzr",
            "mov x9, xzr",
            "mov x10, xzr",
            "mov x11, xzr",
            "mov x12, xzr",
            "mov x13, xzr",
            "mov x14, xzr",
            "mov x15, xzr",
            "mov x16, xzr",
            "mov x17, xzr",
            "movi v0.16b, #0",
            "movi v1.16b, #0",
            "movi v2.16b, #0",
            "movi v3.16b, #0",
            "movi v4.16b, #0",
            "movi v5.16b, #0",
            "movi v6.16b, #0",
            "movi v7.16b, #0",
            "movi v8.16b, #0",
            "movi v9.16b, #0",
            "movi v10.16b, #0",
            "movi v11.16b, #0",
            "movi v12.16b, #0",
            "movi v13.16b, #0",
            "movi v14.16b, #0",
            "movi v15.16b, #0",
            "movi v16.16b, #0",
            "movi v17.16b, #0",
            "movi v18.16b, #0",
            "movi v19.16b, #0",
            "movi v20.16b, #0",
            "movi v21.16b, #0",
            "movi v22.16b, #0",
            "movi v23.16b, #0",
            "movi v24.16b, #0",
            "movi v25.16b, #0",
            "movi v26.16b, #0",
            "movi v27.16b, #0",
            "movi v28.16b, #0",
            "movi v29.16b, #0",
            "movi v30.16b, #0",
            "movi v31.16b, #0",
            clobber_abi("C"),
            options(nomem, nostack)
        )
    };
}

/// Chatty is not released for other processors: there only the stack is wiped.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn clear_registers() {}

/// Chatty was attacked and its keys are wiped: put random bits where [`scrub_stack`] puts zeros. Whoever changes or reads
/// this thread's registers and stack finds noise there, and can't tell where anything was.
#[inline(never)]
pub fn poison() {
    clear_registers();
    let mut noise = [0u8; 64 * 1024];
    // (without random bits there are zeros, which hide the same)
    let _ = getrandom::fill(&mut noise);
    fill_registers(noise.first_chunk().expect("64 KiB hold 512 bytes"));
    std::hint::black_box(&mut noise);
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
#[inline(never)]
fn fill_registers(noise: &[u8; 512]) {
    // SAFETY: reads the first 256 bytes of `noise`, and "sysv64" names all registers that change.
    unsafe {
        std::arch::asm!(
            "movups xmm0, [{0} + 0]", "movups xmm1, [{0} + 16]", "movups xmm2, [{0} + 32]", "movups xmm3, [{0} + 48]",
            "movups xmm4, [{0} + 64]", "movups xmm5, [{0} + 80]", "movups xmm6, [{0} + 96]", "movups xmm7, [{0} + 112]",
            "movups xmm8, [{0} + 128]", "movups xmm9, [{0} + 144]", "movups xmm10, [{0} + 160]", "movups xmm11, [{0} + 176]",
            "movups xmm12, [{0} + 192]", "movups xmm13, [{0} + 208]", "movups xmm14, [{0} + 224]", "movups xmm15, [{0} + 240]",
            in(reg) noise.as_ptr(), clobber_abi("sysv64"), options(readonly, nostack)
        )
    };
}

/// See above.
#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
#[inline(never)]
fn fill_registers(noise: &[u8; 512]) {
    // SAFETY: reads the 512 bytes of `noise`, and "C" names all registers that change.
    unsafe {
        std::arch::asm!(
            "ldp q0, q1, [{0}, #0]", "ldp q2, q3, [{0}, #32]", "ldp q4, q5, [{0}, #64]", "ldp q6, q7, [{0}, #96]",
            "ldp q8, q9, [{0}, #128]", "ldp q10, q11, [{0}, #160]", "ldp q12, q13, [{0}, #192]", "ldp q14, q15, [{0}, #224]",
            "ldp q16, q17, [{0}, #256]", "ldp q18, q19, [{0}, #288]", "ldp q20, q21, [{0}, #320]", "ldp q22, q23, [{0}, #352]",
            "ldp q24, q25, [{0}, #384]", "ldp q26, q27, [{0}, #416]", "ldp q28, q29, [{0}, #448]", "ldp q30, q31, [{0}, #480]",
            in(reg) noise.as_ptr(), clobber_abi("C"), options(readonly, nostack)
        )
    };
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn fill_registers(_: &[u8; 512]) {}

/// The low half of the large registers of this thread, the parts that every x86-64 processor has.
#[cfg(all(test, unix, target_arch = "x86_64"))]
#[allow(unsafe_code)]
#[inline(never)]
pub(crate) fn registers() -> [u8; 256] {
    let mut all = [0u8; 256];
    // SAFETY: writes 16 registers of 16 bytes into `all`, which has room for them, and changes no register.
    unsafe {
        std::arch::asm!(
            "movups [{0}], xmm0", "movups [{0} + 16], xmm1", "movups [{0} + 32], xmm2", "movups [{0} + 48], xmm3",
            "movups [{0} + 64], xmm4", "movups [{0} + 80], xmm5", "movups [{0} + 96], xmm6", "movups [{0} + 112], xmm7",
            "movups [{0} + 128], xmm8", "movups [{0} + 144], xmm9", "movups [{0} + 160], xmm10", "movups [{0} + 176], xmm11",
            "movups [{0} + 192], xmm12", "movups [{0} + 208], xmm13", "movups [{0} + 224], xmm14", "movups [{0} + 240], xmm15",
            in(reg) all.as_mut_ptr(), options(nostack, preserves_flags)
        )
    };
    all
}

/// All of the large registers of this thread.
#[cfg(all(test, unix, target_arch = "aarch64"))]
#[allow(unsafe_code)]
#[inline(never)]
pub(crate) fn registers() -> [u8; 512] {
    let mut all = [0u8; 512];
    // SAFETY: writes 32 registers of 16 bytes into `all`, which has room for them, and changes no register.
    unsafe {
        std::arch::asm!(
            "stp q0, q1, [{0}, #0]", "stp q2, q3, [{0}, #32]", "stp q4, q5, [{0}, #64]",
            "stp q6, q7, [{0}, #96]", "stp q8, q9, [{0}, #128]", "stp q10, q11, [{0}, #160]",
            "stp q12, q13, [{0}, #192]", "stp q14, q15, [{0}, #224]", "stp q16, q17, [{0}, #256]",
            "stp q18, q19, [{0}, #288]", "stp q20, q21, [{0}, #320]", "stp q22, q23, [{0}, #352]",
            "stp q24, q25, [{0}, #384]", "stp q26, q27, [{0}, #416]", "stp q28, q29, [{0}, #448]",
            "stp q30, q31, [{0}, #480]",
            in(reg) all.as_mut_ptr(), options(nostack, preserves_flags)
        )
    };
    all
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
        #[cfg(target_os = "linux")]
        super::look_whether_opened();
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
            // What the kernel does with it: the files of a closed process are not its user's. Unknown counts as open.
            #[cfg(target_os = "linux")]
            let about = crate::integrity::proc::metadata("/proc/self/stat");
            #[cfg(target_os = "android")]
            let about = std::fs::metadata("/proc/self/stat");
            let owner = about.map(|info| std::os::unix::fs::MetadataExt::uid(&info));
            if open || (euid() != 0 && owner.map_or(true, |owner| owner == euid())) {
                return Err("the system did not close it".into());
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) mod windows {
    use crate::winapi::*;
    use std::os::windows::io::AsRawHandle;
    use std::process::{Child, Command};
    use std::ptr::{null, null_mut};
    use std::sync::mpsc::channel;
    use std::sync::{Mutex, OnceLock};

    /// Everyone, the owner included (OW limits the owner's implicit rights,
    /// WRITE_DAC among them, so it cannot undo this): SYNCHRONIZE,
    /// PROCESS_QUERY_LIMITED_INFORMATION and PROCESS_TERMINATE only.
    /// SYSTEM keeps full access. Protected: no inherited entries.
    pub const PROCESS_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x101001;;;OW)(A;;0x101001;;;WD)";

    /// The same for a thread: SYNCHRONIZE, THREAD_QUERY_INFORMATION and its LIMITED form.
    pub const THREAD_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x100840;;;OW)(A;;0x100840;;;WD)";

    /// For whatever is made without an access list of its own, as threads are: "generic execute" only.
    /// For a thread that is to see it and wait for it, for a process also to end it. (Not numbers: Windows
    /// gives this list to things of every kind, and what lets one look at a thread copies a process's handles.)
    /// But one number for ourselves: a thread's THREAD_QUERY_INFORMATION, as a newer Windows says only by that where a
    /// thread started. No process gets this list: [`while_starting`] puts another in its place, or it is made with its own.
    const NEW_SDDL: &str = "D:(A;;GA;;;SY)(A;;GX;;;OW)(A;;0x40;;;OW)(A;;GX;;;WD)";

    /// Our token: others may ask who we are, and we may also copy it. Nobody may change the list above in it.
    const TOKEN_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x2000e;;;OW)(A;;0x20008;;;WD)";

    /// What we do with our own token, by a handle from before it was closed.
    const TOKEN_USED: u32 = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT;

    /// An access list, from its text.
    pub struct AccessList(PSECURITY_DESCRIPTOR);

    impl AccessList {
        pub fn new(sddl: &str) -> Option<AccessList> {
            let (sddl, mut descriptor) = (wide(sddl), null_mut());
            // SAFETY: a NUL-terminated SDDL string in; a LocalAlloc'd descriptor out, which `drop` frees.
            let made = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut())
            };
            (made != 0).then_some(AccessList(descriptor))
        }

        /// For making something that has it from the first moment. Valid as long as this list is.
        pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: self.0, bInheritHandle: 0 }
        }

        /// Give it to what `object` opens, in place of the one that has.
        fn give(&self, object: HANDLE) -> bool {
            // SAFETY: our own valid descriptor; a handle that lacks the right for this makes it fail.
            unsafe { SetKernelObjectSecurity(object, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, self.0) != 0 }
        }

        /// Have whatever is made by the process with this token, and has none of its own, get it.
        fn give_to_new(&self, token: HANDLE) -> bool {
            let (mut present, mut defaulted, mut list) = (0, 0, TOKEN_DEFAULT_DACL::default());
            // SAFETY: the list points into our own valid descriptor, and Windows copies it into the token.
            unsafe {
                GetSecurityDescriptorDacl(self.0, &mut present, &mut list.DefaultDacl, &mut defaulted) != 0
                    && present != 0
                    && SetTokenInformation(token, TokenDefaultDacl, (&raw const list).cast(), size_of_val(&list) as u32) != 0
            }
        }
    }

    impl Drop for AccessList {
        fn drop(&mut self) {
            // SAFETY: ours, and freed once.
            unsafe { LocalFree(self.0) };
        }
    }

    /// Our own token, good for [`TOKEN_USED`], as a number. It stays open.
    static TOKEN: OnceLock<usize> = OnceLock::new();

    /// Use this handle to it: the starter opened it, and then closed the token.
    pub fn adopt_token(handle: usize) {
        let _ = TOKEN.set(handle);
    }

    fn token() -> Option<HANDLE> {
        if TOKEN.get().is_none() {
            let mut token = null_mut();
            // SAFETY: `token` receives a handle to our own token, which stays open for as long as we run.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_USED, &mut token) } != 0 {
                let _ = TOKEN.set(token as usize);
            }
        }
        TOKEN.get().map(|&token| token as HANDLE)
    }

    /// Have all threads of ours be born closed, and nobody change that.
    fn close_new_threads() {
        let Some(token) = token() else { return };
        let lists = (AccessList::new(NEW_SDDL), AccessList::new(TOKEN_SDDL));
        if let (Some(new), Some(own)) = lists {
            let mut closed = null_mut();
            // SAFETY: opens our own token again, only to change its access list. One closed earlier refuses that.
            if new.give_to_new(token) && unsafe { OpenProcessToken(GetCurrentProcess(), WRITE_DAC, &mut closed) } != 0 {
                own.give(Owned(closed).0);
            }
        }
    }

    /// The same for the process that `child` opens, before it runs: its threads are born closed from the
    /// first one Windows makes in it. Then a handle to its token, in it, is all that can change that.
    pub fn close_token_of(child: HANDLE) -> Result<usize, String> {
        let (token, mut theirs) = (close_token(child)?, null_mut());
        // SAFETY: a copy of our own handle, for a process that we made.
        if unsafe { DuplicateHandle(GetCurrentProcess(), token.0, child, &mut theirs, TOKEN_USED, 0, 0) } == 0 {
            return Err(format!("a handle for it: {}", std::io::Error::last_os_error()));
        }
        Ok(theirs as usize)
    }

    /// The same, for one that needs no handle to its token. Gives ours.
    pub fn close_token(child: HANDLE) -> Result<Owned, String> {
        let failed = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
        let mut token = null_mut();
        // SAFETY: a process that we made and have every right to; the token's handle here is closed by Owned.
        unsafe {
            if OpenProcessToken(child, TOKEN_USED | WRITE_DAC, &mut token) == 0 {
                return Err(failed("its token"));
            }
            let token = Owned(token);
            let (Some(new), Some(own)) = (AccessList::new(NEW_SDDL), AccessList::new(TOKEN_SDDL)) else {
                return Err(failed("an access list"));
            };
            if !new.give_to_new(token.0) || !own.give(token.0) {
                return Err(failed("closing its token"));
            }
            Ok(token)
        }
    }

    /// A copy of our own token, for making a process with it. Windows opens the token of whoever makes a process in a
    /// container, for more than a closed one allows even to itself. Only who has this handle can use the copy.
    pub fn copy_of_token() -> Result<Owned, String> {
        let failed = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
        let (mut opened, mut copy) = (null_mut(), null_mut());
        // SAFETY: our own token, by the handle from before it was closed, or else by one that Owned closes. The copy
        // is closed by Owned, too.
        unsafe {
            if TOKEN.get().is_none() && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut opened) == 0 {
                return Err(failed("our own token"));
            }
            let opened = Owned(opened);
            let own = TOKEN.get().map_or(opened.0, |&token| token as HANDLE);
            if DuplicateTokenEx(own, TOKEN_ALL_ACCESS, null(), SecurityImpersonation, TokenPrimary, &mut copy) == 0 {
                return Err(failed("a copy of our own token"));
            }
        }
        Ok(Owned(copy))
    }

    /// Held while a program is started, and while someone looks whether threads are born closed.
    static STARTING: Mutex<()> = Mutex::new(());

    /// Start a program: what [`NEW_SDDL`] closes would otherwise include its token, even to itself. So for that
    /// moment new things get the access list that Windows gives by itself; our threads born then are closed after.
    pub fn spawn(command: &mut Command) -> std::io::Result<Child> {
        while_starting(|| command.spawn())?
    }

    /// Do `start`, which has Windows start a program, as [`spawn`] does. An error: it was not done.
    pub fn while_starting<T>(start: impl FnOnce() -> T) -> std::io::Result<T> {
        let _one = STARTING.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&token) = TOKEN.get() else { return Ok(start()) }; // nothing is closed yet
        let token = token as HANDLE;
        let user =
            User::of_current().and_then(|user| user.name()).ok_or_else(|| std::io::Error::other("Windows does not say who you are"))?;
        let (open, new) = (AccessList::new(&format!("D:(A;;GA;;;{user})(A;;GA;;;BA)(A;;GA;;;SY)")), AccessList::new(NEW_SDDL));
        let (Some(open), Some(new)) = (open, new) else { return Err(std::io::Error::last_os_error()) };
        if !open.give_to_new(token) {
            return Err(std::io::Error::last_os_error());
        }
        let started = start();
        new.give_to_new(token); // (if ever not, `closed` says so)
        protect_threads();
        Ok(started)
    }

    /// Close a program that we started, and the threads it has by now, to your other programs.
    pub fn close_child(child: &Child) {
        if let Some(list) = AccessList::new(PROCESS_SDDL) {
            list.give(child.as_raw_handle());
        }
        close_threads(child.id());
    }

    pub fn harden(debugger_allowed: bool) {
        restrict_access();
        if !debugger_allowed {
            close_new_threads(); // before others are closed: none may be born open meanwhile
            protect_threads();
        }
        // SAFETY: plain flags; both only change what Windows does if Chatty crashes.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
            WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP);
        }
        set_rules(debugger_allowed);
    }

    /// What Windows is to refuse in this process from now on. Each stays for as long as it runs.
    fn set_rules(debugger_allowed: bool) {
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
    }

    /// The rules that every process of Chatty keeps to, the ones without keys too. An error: one does not hold.
    pub fn keep_rules() -> Result<(), String> {
        set_rules(super::debugger_allowed());
        rules_hold(super::debugger_allowed())
    }

    fn rules_hold(debugger_allowed: bool) -> Result<(), String> {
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
        Ok(())
    }

    pub fn closed(debugger_allowed: bool) -> Result<(), String> {
        rules_hold(debugger_allowed)?;
        match still_open() {
            None => Err("the system refuses the look at it a thread".into()),
            Some(open) if open.process => Err("other programs may still open it".into()),
            Some(open) if open.token && !debugger_allowed => Err("other programs may still change its token".into()),
            Some(open) if open.new_threads && !debugger_allowed => Err("other programs may still open its new threads".into()),
            Some(_) => Ok(()),
        }
    }

    /// What an ordinary program of yours can still open.
    pub struct Open {
        /// This process, to read it.
        pub process: bool,
        /// Its token, to have its threads born open.
        token: bool,
        /// A thread that starts now, to make it run something else.
        new_threads: bool,
    }

    /// Ask by trying: access lists count for Chatty itself, too. None if there is no thread for it.
    ///
    /// Tried without the rights that lead past every access list, which an administrator's terminal may have
    /// turned on, and so on a thread of its own. This one gives it a token: a thread that was born
    /// closed may not be able to give itself one, but whoever starts a thread may do anything with it.
    pub fn still_open() -> Option<Open> {
        let _none_starting = STARTING.lock().unwrap_or_else(|e| e.into_inner());
        let (go, wait) = channel::<()>();
        let look = std::thread::Builder::new().spawn(move || {
            let _ = wait.recv();
            let mut token = null_mut();
            // SAFETY: opened by their ids, and closed again; `token` receives a handle.
            unsafe {
                Open {
                    process: Owned(OpenProcess(PROCESS_VM_READ, 0, std::process::id())).is_open(),
                    token: OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &mut token) != 0 && Owned(token).is_open(),
                    new_threads: Owned(OpenThread(THREAD_SET_CONTEXT, 0, GetCurrentThreadId())).is_open(),
                }
            }
        });
        let look = look.ok()?;
        let (mut own, mut copy) = (null_mut(), null_mut());
        // SAFETY: a copy of our own token, whose rights are turned off, for that thread alone; Owned closes our handles.
        unsafe {
            let used = TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_ADJUST_PRIVILEGES;
            // (What `TOKEN_SDDL` still allows, so this works before a token is adopted, too.)
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut own) != 0
                && DuplicateTokenEx(Owned(own).0, used, null(), SecurityImpersonation, TokenImpersonation, &mut copy) != 0
            {
                let copy = Owned(copy);
                AdjustTokenPrivileges(copy.0, 1, null(), 0, null_mut(), null_mut());
                SetThreadToken(&look.as_raw_handle(), copy.0);
            }
        }
        let _ = go.send(());
        look.join().ok()
    }

    /// The threads of a process, by id.
    pub fn threads(process: u32) -> Vec<u32> {
        // (one question to Windows, where a snapshot takes one for each thread of the whole computer)
        crate::integrity::threads_now(process).unwrap_or_else(|| threads_by_snapshot(process))
    }

    fn threads_by_snapshot(process: u32) -> Vec<u32> {
        let mut found = Vec::new();
        // SAFETY: a thread snapshot, walked with a correctly sized entry.
        unsafe {
            let snapshot = Owned(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
            if !snapshot.is_open() {
                return found;
            }
            let mut entry = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..Default::default() };
            let mut more = Thread32First(snapshot.0, &mut entry);
            while more != 0 {
                if entry.th32OwnerProcessID == process {
                    found.push(entry.th32ThreadID);
                }
                more = Thread32Next(snapshot.0, &mut entry);
            }
        }
        found
    }

    pub fn protect_threads() {
        close_threads(std::process::id());
    }

    pub fn close_threads(process: u32) {
        close_these(threads(process));
    }

    /// The same for the threads with these numbers.
    pub fn close_these(threads: impl IntoIterator<Item = u32>) {
        let Some(list) = AccessList::new(THREAD_SDDL) else { return };
        for id in threads {
            // SAFETY: opened only to set its access list, then closed. One closed earlier refuses this, and needs nothing.
            let thread = Owned(unsafe { OpenThread(WRITE_DAC, 0, id) });
            if thread.is_open() {
                list.give(thread.0);
            }
        }
    }

    pub fn restrict_access() {
        if let Some(list) = AccessList::new(PROCESS_SDDL) {
            // SAFETY: a handle that is always valid, to this process.
            list.give(unsafe { GetCurrentProcess() });
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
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

    /// Give up the right that lets an administrator past every access list: from here on as an ordinary program.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    pub(crate) fn without_privileges() {
        use crate::winapi::*;
        use std::ptr::{null, null_mut};
        let mut token = null_mut();
        // SAFETY: our own token, with all privileges turned off, then closed.
        unsafe {
            assert_ne!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &mut token), 0);
            let token = Owned(token);
            assert_ne!(AdjustTokenPrivileges(token.0, 1, null(), 0, null_mut(), null_mut()), 0);
        }
    }

    #[test]
    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn other_programs_cannot_take_over_chattys_threads() {
        use crate::winapi::*;
        use windows_sys::Win32::System::Threading::{THREAD_QUERY_INFORMATION, THREAD_SET_CONTEXT};
        if std::env::var_os("CHATTY_HARDENING_CHILD").is_none() {
            return in_child("other_programs_cannot_take_over_chattys_threads");
        }
        // SAFETY: opens one of our threads and closes it again.
        let opens = |id: u32, access: u32| Owned(unsafe { OpenThread(access, 0, id) }).is_open();
        without_privileges();
        assert!(super::windows::threads(std::process::id()).iter().all(|&id| opens(id, THREAD_SET_CONTEXT)), "open to begin with");
        super::harden_process();
        super::protect_threads(); // the watchdog's own thread, too
        let threads = super::windows::threads(std::process::id());
        assert!(threads.len() >= 2);
        for id in threads {
            assert!(!opens(id, THREAD_SET_CONTEXT) && !opens(id, WRITE_DAC), "thread {id} can be taken over");
        }
        // One that starts later, before anything looks again.
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (tell, told) = std::sync::mpsc::channel();
        let later = std::thread::spawn(move || {
            // SAFETY: a plain number.
            tell.send(unsafe { GetCurrentThreadId() }).unwrap();
            let _ = wait.recv();
        });
        let id = told.recv().unwrap();
        assert!(opens(id, THREAD_QUERY_INFORMATION), "the watchdog can't ask where it started");
        assert!(!opens(id, THREAD_SET_CONTEXT) && !opens(id, WRITE_DAC), "a new thread can be taken over");
        drop(go);
        later.join().unwrap();
        let mut token = std::ptr::null_mut();
        // SAFETY: asks for a handle, which this must not get.
        let changes = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &mut token) } != 0;
        assert!(!changes, "new threads can be had open again");
        assert_eq!(super::closed(), Ok(()));
    }

    /// What Chatty starts can open its own token, as any program can, and threads are born closed again after.
    #[test]
    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn a_program_that_chatty_starts_is_not_closed_to_itself() {
        use crate::winapi::*;
        const STARTED: &str = "CHATTY_STARTED_CHILD";
        if std::env::var_os(STARTED).is_some() {
            assert!(User::of_current().is_some_and(|user| user.name().is_some()), "it cannot ask who it is");
            return;
        }
        if std::env::var_os("CHATTY_HARDENING_CHILD").is_none() {
            return in_child("a_program_that_chatty_starts_is_not_closed_to_itself");
        }
        without_privileges();
        super::harden_process();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "hardening::tests::a_program_that_chatty_starts_is_not_closed_to_itself"]).env(STARTED, "1");
        assert!(super::spawn(&mut command).unwrap().wait().unwrap().success());
        assert_eq!(super::closed(), Ok(()));
        let child = super::spawn_closed(command.env_remove(STARTED).arg("--list")).unwrap();
        // SAFETY: opens it, if that works, and closes it again.
        let opens = Owned(unsafe { OpenProcess(PROCESS_VM_READ, 0, child.id()) }).is_open();
        assert!(!opens, "Tor would be open");
        assert!(child.wait_with_output().unwrap().status.success());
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

    /// In a process of its own, as it stays so.
    #[test]
    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn a_process_that_was_opened_again_is_noticed() {
        const CHILD: &str = "CHATTY_OPENED_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "hardening::tests::a_process_that_was_opened_again_is_noticed"])
                .env(CHILD, "1")
                .env_remove(super::ALLOW_DEBUGGER)
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let set = |open: libc::c_ulong| {
            let zero = 0 as libc::c_ulong;
            // SAFETY: PR_SET_DUMPABLE takes plain numbers.
            assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, open, zero, zero, zero) }, 0);
        };
        set(0);
        super::closed_by_starter();
        super::unix::harden(false);
        assert_eq!(super::closed_from_start(), Ok(()));
        set(1);
        super::unix::harden(false);
        assert!(super::closed_from_start().unwrap_err().contains("Your keys stay locked"));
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
        if super::tracer() == Ok(None) && !super::debugger_allowed() {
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
        assert_eq!(super::tracer(), Ok(None));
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
        assert_eq!(found, Ok(Some(tracer as u32)));
        assert!(refused.is_err());
        assert_eq!(super::tracer(), Ok(None));
    }

    #[test]
    fn the_stack_scrubber_runs() {
        super::scrub_stack();
    }

    /// (elsewhere the system has some of them kept for whoever called)
    #[cfg(all(unix, target_arch = "x86_64"))]
    #[allow(unsafe_code)]
    #[test]
    fn the_large_registers_are_cleared() {
        let ones = [0xffu8; 16];
        // SAFETY: reads 16 bytes of `ones`; the registers that change are named.
        unsafe {
            std::arch::asm!(
                "movups xmm5, [{0}]", "movups xmm8, [{0}]", "movups xmm15, [{0}]",
                in(reg) ones.as_ptr(), out("xmm5") _, out("xmm8") _, out("xmm15") _, options(nostack)
            )
        };
        super::clear_registers();
        assert_eq!(super::registers(), [0; 256]);
        // After an attack there is noise in each of them, another each time.
        let mut noise = [0u8; 512];
        let mut seen = std::collections::HashSet::new();
        for _ in 0..2 {
            getrandom::fill(&mut noise).unwrap();
            super::fill_registers(&noise);
            let registers = super::registers();
            // (looking takes one or two of them, in a release build)
            let kept = registers.chunks(16).zip(noise.chunks(16)).filter(|(here, noise)| here == noise).count();
            assert!(kept >= 14, "{kept} of 16");
            seen.extend(registers.chunks(16).map(<[u8]>::to_vec));
        }
        assert!(seen.len() >= 28);
    }
}
