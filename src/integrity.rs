// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Detecting memory manipulation while Chatty runs.
//!
//! `hardening` makes Chatty's memory hard to reach; the kernel guard (`guard`)
//! puts itself in the way of an administrator too. This module notices when
//! someone got in anyway, and then stops Chatty before they get its keys.
//!
//! From the moment a command that handles secrets starts (`harden_process`),
//! a watchdog thread checks, at once and then every two seconds:
//!
//! * **a debugger**: is any process tracing Chatty? (Linux: TracerPid;
//!   Windows: IsDebuggerPresent / CheckRemoteDebuggerPresent)
//! * **Chatty's code**: is the code in memory still what was loaded? A hash of
//!   every executable region (Chatty's own and its libraries') is taken at the
//!   start and compared each time, so an inline hook or a patched check shows.
//! * **foreign code** (Linux): did executable memory appear that no file on
//!   disk backs (injected shellcode, a library loaded from memory), a library
//!   from outside the system's library directories, or a kernel uprobe on
//!   Chatty's code?
//! * **the keys**: does every secret in guarded memory (`locked`) still match
//!   its tag?
//!
//! With your permission (you are asked as you set Chatty up, and `chatty guard
//! watch on` or `off` changes it), it also looks at the other programs on this
//! computer: is a known debugger, memory editor or injector running, and does
//! another program hold access to Chatty's memory? And with a permission of its
//! own (`chatty guard devices on`), at devices that can read memory without any
//! program: see `hardware`.
//!
//! On any of these, Chatty wipes the keys in guarded memory, says what it saw
//! and exits with status 70 (`tamper`). To debug Chatty on purpose, set
//! CHATTY_ALLOW_DEBUGGING=1: debugger and code checks are then skipped (a
//! breakpoint changes code), the others stay.
//!
//! Before keys are unlocked, `startup_risks` also names what may have injected
//! code at start-up (LD_PRELOAD and friends), and the CLI asks before going on.
//!
//! Limits: this runs inside Chatty, so an attacker with full control of the
//! process could switch the watchdog off before it looks again. It raises the
//! cost and catches the clumsy and the automatic; the kernel guard stops the rest.

use sha2::{Digest, Sha256};
use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// The exit status after tampering (EX_SOFTWARE).
pub const TAMPER_EXIT: i32 = 70;
/// Set to 1 to allow debugging Chatty.
pub const ALLOW_DEBUGGING: &str = "CHATTY_ALLOW_DEBUGGING";
const INTERVAL: Duration = Duration::from_secs(2);

/// What the watchdog saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    Debugger(String),
    CodeModified(String),
    ForeignCode(String),
    SecretModified,
    /// A known memory editor, debugger or injector is running on this computer.
    Interference(String),
    /// Another process holds something that reads or writes Chatty's memory.
    ForeignAccess(String),
    /// A device that can read all of this computer's memory (see `hardware`).
    Hardware(String),
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Finding::Debugger(who) => write!(f, "a debugger is attached to Chatty ({who})"),
            Finding::CodeModified(region) => write!(f, "Chatty's code was changed in memory ({region})"),
            Finding::ForeignCode(what) => write!(f, "foreign code appeared in Chatty's memory: {what}"),
            Finding::SecretModified => f.write_str("a key in Chatty's protected memory was changed"),
            Finding::Interference(what) => {
                write!(f, "{what} is running on this computer: a tool that reads or changes other programs' memory")
            }
            Finding::ForeignAccess(what) | Finding::Hardware(what) => f.write_str(what),
        }
    }
}

/// Stop Chatty after tampering: wipe the keys, say why, exit with `TAMPER_EXIT`.
pub fn tamper(finding: Finding) -> ! {
    // Several threads may notice at once: the first stops Chatty, the others wait for it.
    static STOPPING: AtomicBool = AtomicBool::new(false);
    if STOPPING.swap(true, Ordering::SeqCst) {
        loop {
            std::thread::park();
        }
    }
    let keys = if crate::locked::wipe_all() {
        "wiped its keys from memory and stopped"
    } else {
        "stopped, and its keys are gone from memory with it (one was in use, so it could not be wiped first)"
    };
    // The full-screen app may own the terminal: give it back, so this is seen.
    if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        let _ = crossterm::terminal::disable_raw_mode();
        let _ = crossterm::execute!(
            std::io::stderr(),
            crossterm::event::DisableMouseCapture,
            crossterm::terminal::LeaveAlternateScreen,
            crossterm::cursor::Show
        );
    }
    // Not eprintln, which panics if nobody can hear it.
    let _ = writeln!(
        std::io::stderr(),
        "\nchatty: {finding}.\nChatty {keys}, so whoever did this cannot take them from here on.\n\
         (To debug Chatty on purpose, set {ALLOW_DEBUGGING}=1.)"
    );
    std::process::exit(TAMPER_EXIT)
}

pub fn allow_debugging() -> bool {
    std::env::var(ALLOW_DEBUGGING).is_ok_and(|v| v == "1")
}

/// Tools made to read, change or inject into other programs' memory: (name,
/// program file names without .exe, lower case). Any of them running, anywhere
/// on this computer, stops Chatty. Renaming one gets past this list, which is
/// why the watchdog also looks for what such tools do (debuggers, handles,
/// injected code); the list catches them before they act, and names them. No name that an
/// everyday program also has: "scylla" is a database, "r2" a storage tool.
pub const KNOWN_TOOLS: &[(&str, &[&str])] = &[
    ("Cheat Engine", &["cheatengine", "cheatengine-x86_64", "cheatengine-x86_64-sse4-avx2", "cheatengine-i386", "cheat engine"]),
    ("x64dbg", &["x64dbg", "x32dbg", "x96dbg"]),
    ("OllyDbg", &["ollydbg"]),
    ("WinDbg", &["windbg", "windbgx", "dbgx.shell"]),
    ("IDA", &["ida", "ida64", "idaq", "idaq64"]),
    ("ReClass", &["reclass", "reclass.net", "reclassex", "reclassex64"]),
    ("System Informer (Process Hacker)", &["systeminformer", "processhacker"]),
    ("HxD", &["hxd", "hxd32", "hxd64"]),
    ("ArtMoney", &["artmoney"]),
    ("Extreme Injector", &["extreme injector v3", "extreme injector"]),
    ("Xenos injector", &["xenos", "xenos64"]),
    ("Scylla", &["scylla_x64", "scylla_x86"]),
    ("Frida", &["frida", "frida-server", "frida-inject"]),
    ("GDB", &["gdb", "gdbserver"]),
    ("LLDB", &["lldb", "lldb-server"]),
    ("strace", &["strace"]),
    ("ltrace", &["ltrace"]),
    ("scanmem / GameConqueror", &["scanmem", "gameconqueror"]),
    ("PINCE", &["pince"]),
    ("radare2", &["radare2"]),
    ("edb", &["edb"]),
];

/// Which known tool a program file named `name` is, if any.
pub fn known_tool(name: &str) -> Option<&'static str> {
    let stem = file_stem(name);
    KNOWN_TOOLS.iter().find(|(_, files)| files.contains(&stem.as_str())).map(|(tool, _)| *tool)
}

/// More program names to treat as known tools, comma-separated (your own
/// additions to `KNOWN_TOOLS`; it can only add to the list).
pub const EXTRA_TOOLS: &str = "CHATTY_EXTRA_KNOWN_TOOLS";

fn file_stem(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name).to_lowercase();
    base.strip_suffix(".exe").map(str::to_owned).unwrap_or(base)
}

/// Which tool a program file named `name` is, from `KNOWN_TOOLS` and `extra`.
fn tool_named(name: &str, extra: &[String]) -> Option<String> {
    known_tool(name).map(str::to_owned).or_else(|| {
        let stem = file_stem(name);
        extra.contains(&stem).then_some(stem)
    })
}

/// Whether the watchdog may look at the other programs on this computer.
static OTHERS: AtomicBool = AtomicBool::new(true);

/// Allow the watchdog to look at the *other* programs on this computer (which
/// ones run, and which of them can reach Chatty's memory), or stop it doing so.
/// That needs your permission; Chatty always checks itself.
pub fn watch_others(allowed: bool) {
    let before = OTHERS.swap(allowed, Ordering::SeqCst);
    #[cfg(windows)]
    if allowed && !before {
        // Who holds a handle to Chatty was not looked at until now: those that do already started it.
        if let Some(watch) = WATCH.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            watch.holders = windows::holders();
        }
    }
    let _ = before;
}

pub fn watching_others() -> bool {
    OTHERS.load(Ordering::SeqCst)
}

/// The first known tool running, other than in this process.
fn interference() -> Option<String> {
    let extra: Vec<String> =
        std::env::var(EXTRA_TOOLS).unwrap_or_default().split(',').map(str::trim).map(file_stem).filter(|s| !s.is_empty()).collect();
    let own = std::process::id();
    #[cfg(target_os = "linux")]
    let processes = linux::processes();
    #[cfg(windows)]
    let processes = windows::processes();
    #[cfg(not(any(target_os = "linux", windows)))]
    let processes: Vec<(u32, Vec<String>)> = Vec::new();
    processes
        .into_iter()
        .filter(|(pid, _)| *pid != own)
        .find_map(|(pid, names)| names.iter().find_map(|file| Some(format!("{} ({file}, process {pid})", tool_named(file, &extra)?))))
}

/// One executable region and the hash of its contents when the watch began.
#[derive(Debug, Clone)]
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
struct CodeRegion {
    start: u64,
    end: u64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    inode: u64,
    name: String,
    hash: [u8; 32],
    /// False if, already when the watch began, it differed from its file on disk.
    pristine: bool,
}

struct Watch {
    code: Vec<CodeRegion>,
    #[cfg(target_os = "linux")]
    mem: std::fs::File,
    /// Modules loaded when the watch began (lower-case paths).
    #[cfg(windows)]
    modules: std::collections::HashSet<String>,
    /// Processes holding a handle to Chatty with memory access when the watch
    /// began: the program that started it, its console.
    #[cfg(windows)]
    holders: std::collections::HashSet<u32>,
}

static WATCH: Mutex<Option<Watch>> = Mutex::new(None);
#[cfg(target_os = "linux")]
static MEM: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// Before `hardening` makes the process undumpable: open what reading our own
/// code needs (on Linux, /proc/self/mem is closed to us afterwards).
pub(crate) fn prepare() {
    #[cfg(target_os = "linux")]
    if let Ok(file) = std::fs::File::open("/proc/self/mem") {
        *MEM.lock().unwrap_or_else(|e| e.into_inner()) = Some(file);
    }
}

/// Take the code baseline, check once, and start the watchdog.
pub(crate) fn start() {
    #[cfg(target_os = "linux")]
    let watch = {
        let Some(mem) = MEM.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return; // no /proc: nothing to watch with
        };
        Watch { code: linux::baseline(&mem), mem }
    };
    #[cfg(windows)]
    let watch = Watch {
        code: windows::baseline(),
        modules: windows::modules().into_iter().collect(),
        holders: if watching_others() { windows::holders() } else { Default::default() },
    };
    #[cfg(not(any(target_os = "linux", windows)))]
    let watch = Watch { code: Vec::new() };
    *WATCH.lock().unwrap_or_else(|e| e.into_inner()) = Some(watch);
    if let Err(finding) = check_now() {
        tamper(finding);
    }
    let _ = std::thread::Builder::new().name("chatty-watchdog".into()).spawn(|| loop {
        std::thread::sleep(INTERVAL);
        crate::hardening::protect_threads(); // those started since
        if let Err(finding) = check_now() {
            tamper(finding);
        }
    });
}

/// Whether the watchdog is running in this process.
pub fn watching() -> bool {
    WATCH.lock().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// How many executable regions the watchdog checks.
pub fn code_regions() -> usize {
    WATCH.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(0, |w| w.code.len())
}

/// Run every check once.
pub fn check_now() -> Result<(), Finding> {
    // Debugging on purpose: debuggers, the tools, their handles and breakpoints are expected.
    let debugging = allow_debugging();
    let others = !debugging && watching_others();
    if !debugging {
        if let Some(who) = debugger() {
            return Err(Finding::Debugger(who));
        }
    }
    if others {
        if let Some(tool) = interference() {
            return Err(Finding::Interference(tool));
        }
    }
    {
        let watch = WATCH.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(watch) = watch.as_ref() {
            #[cfg(target_os = "linux")]
            if others {
                if let Some(what) = linux::memory_holders() {
                    return Err(Finding::ForeignAccess(what));
                }
            }
            #[cfg(windows)]
            if others {
                if let Some(what) = windows::foreign_handles(&watch.holders) {
                    return Err(Finding::ForeignAccess(what));
                }
            }
            #[cfg(target_os = "linux")]
            if let Some(what) = linux::foreign_code(&watch.code) {
                return Err(Finding::ForeignCode(what));
            }
            #[cfg(windows)]
            if let Some(what) = windows::foreign_code(&watch.modules) {
                return Err(Finding::ForeignCode(what));
            }
            if !debugging {
                for region in &watch.code {
                    if !region.pristine {
                        return Err(Finding::CodeModified(format!("{}, already before Chatty started watching", region.name)));
                    }
                    #[cfg(target_os = "linux")]
                    let now = linux::hash(&watch.mem, region.start, region.end);
                    #[cfg(windows)]
                    let now = windows::hash(region.start, region.end);
                    #[cfg(not(any(target_os = "linux", windows)))]
                    let now: Option<[u8; 32]> = None;
                    if now.is_some_and(|now| now != region.hash) {
                        return Err(Finding::CodeModified(region.name.clone()));
                    }
                }
            }
        }
    }
    if !crate::locked::verify_all() {
        return Err(Finding::SecretModified);
    }
    if !debugging {
        crate::hardware::check()?;
    }
    Ok(())
}

fn debugger() -> Option<String> {
    #[cfg(target_os = "linux")]
    return linux::tracer();
    #[cfg(windows)]
    return windows::debugger();
    #[cfg(not(any(target_os = "linux", windows)))]
    None
}

/// What may have put foreign code into Chatty as it started: worth asking
/// about before unlocking keys. Empty when nothing did.
pub fn startup_risks() -> Vec<String> {
    let mut risks = Vec::new();
    let variables: &[&str] = if cfg!(target_os = "macos") {
        &["DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH"]
    } else if cfg!(unix) {
        &["LD_PRELOAD", "LD_AUDIT"]
    } else {
        &[]
    };
    for name in variables {
        if let Some(value) = std::env::var_os(name).filter(|v| !v.is_empty()) {
            risks.push(format!("{name} loads code into every program you start: {}", value.to_string_lossy()));
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/etc/ld.so.preload") {
        let libraries: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        if !libraries.is_empty() {
            risks.push(format!("/etc/ld.so.preload loads code into every program on this computer: {}", libraries.join(", ")));
        }
    }
    risks
}

#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
fn digest(bytes: &[u8], hasher: &mut Sha256) {
    hasher.update(bytes);
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::unix::fs::FileExt;

    /// One line of /proc/<pid>/maps.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Mapping {
        pub start: u64,
        pub end: u64,
        pub perms: String,
        pub offset: u64,
        pub inode: u64,
        pub path: String,
    }

    pub fn parse_maps(text: &str) -> Vec<Mapping> {
        text.lines()
            .filter_map(|line| {
                let mut fields = line.splitn(6, ' ');
                let (range, perms, offset, _dev, inode) = (fields.next()?, fields.next()?, fields.next()?, fields.next()?, fields.next()?);
                let path = fields.next().unwrap_or("").trim_start().to_owned();
                let (start, end) = range.split_once('-')?;
                Some(Mapping {
                    start: u64::from_str_radix(start, 16).ok()?,
                    end: u64::from_str_radix(end, 16).ok()?,
                    perms: perms.to_owned(),
                    offset: u64::from_str_radix(offset, 16).ok()?,
                    inode: inode.parse().ok()?,
                    path,
                })
            })
            .collect()
    }

    fn executable(m: &Mapping) -> bool {
        m.perms.as_bytes().get(2) == Some(&b'x')
    }

    fn file_backed(m: &Mapping) -> bool {
        m.inode != 0 && m.path.starts_with('/') && !m.path.starts_with("/memfd:") && !m.path.ends_with(" (deleted)")
    }

    /// Where libraries legitimately come from (glibc loads NSS modules late, from here).
    const SYSTEM_LIBRARIES: [&str; 8] =
        ["/lib/", "/lib64/", "/lib32/", "/usr/lib/", "/usr/lib64/", "/usr/lib32/", "/nix/store/", "/gnu/store/"];

    /// Why `m` is foreign code, if it is.
    pub fn foreign(m: &Mapping, known: &[CodeRegion]) -> Option<String> {
        if !executable(m) || known.iter().any(|k| k.inode == m.inode && k.start <= m.start && m.end <= k.end) {
            return None;
        }
        match m.path.as_str() {
            // The kernel's own, in every process; the last two on 32-bit ARM.
            "[vdso]" | "[vsyscall]" | "[sigpage]" | "[vectors]" => None,
            "[uprobes]" => Some("a kernel uprobe on Chatty's code (someone with administrator rights is tracing it)".into()),
            p if p.starts_with("/memfd:") => Some(format!("code loaded from memory ({p}), as fileless malware does")),
            p if p.ends_with(" (deleted)") => Some(format!("code from a deleted file ({p})")),
            p if !file_backed(m) => Some(format!(
                "{:#x}-{:#x} {} is executable but no file backs it (injected code?)",
                m.start,
                m.end,
                if p.is_empty() { "memory" } else { p }
            )),
            p if SYSTEM_LIBRARIES.iter().any(|dir| p.starts_with(dir)) => None,
            p => Some(format!("a library loaded from {p}, outside the system's library directories")),
        }
    }

    pub fn foreign_code(known: &[CodeRegion]) -> Option<String> {
        let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
        parse_maps(&maps).iter().find_map(|m| foreign(m, known))
    }

    pub fn hash(mem: &std::fs::File, start: u64, end: u64) -> Option<[u8; 32]> {
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 1 << 20];
        let mut at = start;
        while at < end {
            let n = ((end - at) as usize).min(buffer.len());
            mem.read_exact_at(&mut buffer[..n], at).ok()?;
            digest(&buffer[..n], &mut hasher);
            at += n as u64;
        }
        Some(hasher.finalize().into())
    }

    /// Whether the region `m` of memory still holds exactly what its file on
    /// disk has there. Code needs no relocation once loaded (no text
    /// relocations in PIE programs and shared libraries), so any difference
    /// is a hook put in before the watch began. Unknown counts as yes.
    pub fn matches_file(mem: &std::fs::File, m: &Mapping) -> bool {
        let Ok(file) = std::fs::File::open(&m.path) else { return true };
        let Ok(size) = file.metadata().map(|meta| meta.len()) else { return true };
        let len = (m.end - m.start).min(size.saturating_sub(m.offset)); // past the end of the file is zeros
        let (mut on_disk, mut in_memory) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
        let mut done = 0;
        while done < len {
            let n = ((len - done) as usize).min(on_disk.len());
            if file.read_exact_at(&mut on_disk[..n], m.offset + done).is_err()
                || mem.read_exact_at(&mut in_memory[..n], m.start + done).is_err()
            {
                return true;
            }
            if on_disk[..n] != in_memory[..n] {
                return false;
            }
            done += n as u64;
        }
        true
    }

    /// Every file-backed executable region now: Chatty and its libraries.
    pub fn baseline(mem: &std::fs::File) -> Vec<CodeRegion> {
        let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else { return Vec::new() };
        parse_maps(&maps)
            .into_iter()
            .filter(|m| executable(m) && file_backed(m))
            .filter_map(|m| {
                let hash = hash(mem, m.start, m.end)?;
                let name = m.path.rsplit('/').next().unwrap_or(&m.path).to_owned();
                let pristine = matches_file(mem, &m);
                Some(CodeRegion { start: m.start, end: m.end, inode: m.inode, name, hash, pristine })
            })
            .collect()
    }

    /// TracerPid in /proc/self/status.
    pub fn tracer_pid(status: &str) -> Option<u32> {
        let pid: u32 = status.lines().find_map(|l| l.strip_prefix("TracerPid:"))?.trim().parse().ok()?;
        (pid != 0).then_some(pid)
    }

    fn name_of(pid: u32) -> String {
        std::fs::read_to_string(format!("/proc/{pid}/comm")).map(|n| n.trim().to_owned()).unwrap_or_else(|_| "?".into())
    }

    pub fn tracer() -> Option<String> {
        let pid = tracer_pid(&std::fs::read_to_string("/proc/self/status").ok()?)?;
        Some(format!("process {pid}, {}", name_of(pid)))
    }

    fn pids() -> impl Iterator<Item = u32> {
        std::fs::read_dir("/proc").into_iter().flatten().filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
    }

    /// Every process, with its names: the kernel's name for it (comm; the
    /// script's name for a script) and, where readable, its program file.
    pub fn processes() -> Vec<(u32, Vec<String>)> {
        pids()
            .map(|pid| {
                let mut names = vec![name_of(pid)];
                if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
                    names.push(exe.to_string_lossy().trim_end_matches(" (deleted)").to_owned());
                }
                (pid, names)
            })
            .collect()
    }

    /// Whether `target`, an open file's path, is this process's memory.
    pub fn is_our_memory(target: &str, own: u32) -> bool {
        let Some(rest) = target.strip_prefix(&format!("/proc/{own}/")) else { return false };
        rest == "mem" || rest.starts_with("task/") && rest.ends_with("/mem")
    }

    /// A process other than this one with this one's memory open (opened before
    /// Chatty became undumpable, or by root). Only processes whose open files
    /// can be listed are seen: your own, or all of them as root.
    pub fn memory_holders() -> Option<String> {
        let own = std::process::id();
        pids().filter(|&pid| pid != own).find_map(|pid| {
            let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
            fds.filter_map(Result::ok).find_map(|fd| {
                let target = std::fs::read_link(fd.path()).ok()?;
                is_our_memory(&target.to_string_lossy(), own)
                    .then(|| format!("{} (process {pid}) has Chatty's memory open, to read or change it", name_of(pid)))
            })
        })
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use super::*;
    use crate::winapi::*;
    use std::collections::{BTreeMap, HashSet};
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};

    /// Read our own memory without crashing if it is gone (a module unloaded).
    fn read_own(address: u64, buffer: &mut [u8]) -> bool {
        let mut read = 0;
        // SAFETY: ReadProcessMemory on our own process fails instead of faulting.
        unsafe {
            ReadProcessMemory(GetCurrentProcess(), address as *const c_void, buffer.as_mut_ptr().cast(), buffer.len(), &mut read) != 0
                && read == buffer.len()
        }
    }

    fn read_u16(at: u64) -> Option<u16> {
        let mut b = [0u8; 2];
        read_own(at, &mut b).then(|| u16::from_le_bytes(b))
    }

    fn read_u32(at: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        read_own(at, &mut b).then(|| u32::from_le_bytes(b))
    }

    /// The executable sections of the image loaded at `base`, from its PE headers.
    fn image_code(base: u64, module: &str) -> Vec<CodeRegion> {
        const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
        const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
        let sections = || -> Option<Vec<CodeRegion>> {
            if read_u16(base)? != 0x5a4d {
                return None; // no "MZ"
            }
            let nt = base + read_u32(base + 0x3c)? as u64;
            if read_u32(nt)? != 0x4550 {
                return None; // no "PE\0\0"
            }
            let count = read_u16(nt + 6)? as u64;
            let table = nt + 24 + read_u16(nt + 20)? as u64;
            let mut regions = Vec::new();
            for i in 0..count.min(96) {
                let header = table + 40 * i;
                let flags = read_u32(header + 36)?;
                // Writable code (packers, self-patching) changes by design: not compared.
                if flags & IMAGE_SCN_MEM_EXECUTE == 0 || flags & IMAGE_SCN_MEM_WRITE != 0 {
                    continue;
                }
                let mut name = [0u8; 8];
                read_own(header, &mut name);
                let name = String::from_utf8_lossy(&name).trim_end_matches('\0').to_owned();
                let start = base + read_u32(header + 12)? as u64;
                // VirtualSize; some linkers leave it 0 and give only SizeOfRawData.
                let size = match read_u32(header + 8)? {
                    0 => read_u32(header + 16)?,
                    size => size,
                };
                let end = start + size as u64;
                if let Some(hash) = hash(start, end) {
                    regions.push(CodeRegion { start, end, inode: 0, name: format!("{module} {name}"), hash, pristine: true });
                }
            }
            Some(regions)
        };
        sections().unwrap_or_default()
    }

    /// Whether `start..end` is all committed memory of one loaded image.
    fn one_image(start: u64, end: u64) -> bool {
        let mut at = start;
        let mut image = None;
        while at < end {
            // SAFETY: plain old data; all zeros is a valid value.
            let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
            // SAFETY: VirtualQuery only describes our address space, into a struct we own.
            if unsafe { VirtualQuery(at as *const c_void, &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) } == 0
                || info.State != MEM_COMMIT_STATE
                || info.Type != MEM_IMAGE
                || *image.get_or_insert(info.AllocationBase) != info.AllocationBase
            {
                return false;
            }
            at = info.BaseAddress as u64 + info.RegionSize as u64;
        }
        true
    }

    /// The hash of the code at `start..end`, if a loaded image still holds it.
    /// When a DLL is unloaded its addresses can be reused (by the heap, say):
    /// those contents are not its code, and comparing them would be a false alarm.
    pub fn hash(start: u64, end: u64) -> Option<[u8; 32]> {
        if !one_image(start, end) {
            return None;
        }
        hash_memory(start, end)
    }

    /// The hash of whatever is at `start..end` in this process.
    pub fn hash_memory(start: u64, end: u64) -> Option<[u8; 32]> {
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; ((end.saturating_sub(start)) as usize).min(1 << 20)];
        let mut at = start;
        while at < end {
            let n = ((end - at) as usize).min(buffer.len());
            if !read_own(at, &mut buffer[..n]) {
                return None; // unloaded: nothing to compare
            }
            digest(&buffer[..n], &mut hasher);
            at += n as u64;
        }
        Some(hasher.finalize().into())
    }

    /// Every module loaded in this process: (load address, path).
    fn module_list() -> Vec<(u64, String)> {
        let mut out = Vec::new();
        // SAFETY: a module snapshot of our own process, walked with a correctly sized entry.
        unsafe {
            let snapshot = Owned(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0));
            if snapshot.0 == INVALID_HANDLE_VALUE {
                return out;
            }
            let mut entry: MODULEENTRY32W = zeroed();
            entry.dwSize = size_of::<MODULEENTRY32W>() as u32;
            let mut more = Module32FirstW(snapshot.0, &mut entry);
            while more != 0 {
                out.push((entry.modBaseAddr as u64, from_wide(&entry.szExePath)));
                more = Module32NextW(snapshot.0, &mut entry);
            }
        }
        out
    }

    /// Paths of the modules loaded now, lower case.
    pub fn modules() -> Vec<String> {
        module_list().into_iter().map(|(_, path)| path.to_lowercase()).collect()
    }

    /// The code of Chatty and of every DLL loaded now (ntdll, kernel32, ...):
    /// a hook in any of them changes its hash.
    pub fn baseline() -> Vec<CodeRegion> {
        module_list().into_iter().flat_map(|(base, path)| image_code(base, path.rsplit('\\').next().unwrap_or(&path))).collect()
    }

    pub fn debugger() -> Option<String> {
        // SAFETY: plain queries about this process.
        unsafe {
            if IsDebuggerPresent() != 0 {
                return Some("a debugger started or attached to it".into());
            }
            let mut present = 0;
            if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut present) != 0 && present != 0 {
                return Some("a debugger in another process".into());
            }
        }
        None
    }

    /// Every process: (id, [program file name]).
    pub fn processes() -> Vec<(u32, Vec<String>)> {
        let mut out = Vec::new();
        // SAFETY: a process snapshot, walked with a correctly sized entry.
        unsafe {
            let snapshot = Owned(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
            if snapshot.0 == INVALID_HANDLE_VALUE {
                return out;
            }
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut more = Process32FirstW(snapshot.0, &mut entry);
            while more != 0 {
                out.push((entry.th32ProcessID, vec![from_wide(&entry.szExeFile)]));
                more = Process32NextW(snapshot.0, &mut entry);
            }
        }
        out
    }

    /// Executable memory that no program file backs: shellcode, a manually
    /// mapped DLL. Chatty makes none itself (and cannot: Arbitrary Code Guard).
    fn executable_unbacked_memory() -> Option<String> {
        let mut address: usize = 0;
        loop {
            // SAFETY: plain old data; all zeros is a valid value.
            let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
            // SAFETY: VirtualQuery only describes our address space, into a struct we own.
            if unsafe { VirtualQuery(address as *const c_void, &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) } == 0 {
                return None;
            }
            let base = info.BaseAddress as usize;
            if info.State == MEM_COMMIT_STATE
                && info.Protect & PAGE_EXECUTE_ANY != 0
                && (info.Type == MEM_PRIVATE || info.Type == MEM_MAPPED)
            {
                return Some(format!("{base:#x} ({} bytes) is executable but no program file backs it (injected code?)", info.RegionSize));
            }
            let next = base.checked_add(info.RegionSize)?;
            if next <= address {
                return None;
            }
            address = next;
        }
    }

    /// A thread of ours that started outside every program file: one another
    /// process created in Chatty (CreateRemoteThread into shellcode).
    fn injected_thread() -> Option<String> {
        let own = std::process::id();
        // SAFETY: a thread snapshot walked with a correctly sized entry; each
        // thread opened only to ask where it started, then closed.
        unsafe {
            let snapshot = Owned(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
            if snapshot.0 == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut entry: THREADENTRY32 = zeroed();
            entry.dwSize = size_of::<THREADENTRY32>() as u32;
            let mut more = Thread32First(snapshot.0, &mut entry);
            while more != 0 {
                if entry.th32OwnerProcessID == own {
                    let thread = Owned(OpenThread(THREAD_QUERY_INFORMATION, 0, entry.th32ThreadID));
                    let mut start: usize = 0;
                    if thread.0 != 0
                        && NtQueryInformationThread(
                            thread.0,
                            THREAD_QUERY_SET_WIN32_START_ADDRESS,
                            (&mut start as *mut usize).cast(),
                            size_of::<usize>() as u32,
                            std::ptr::null_mut(),
                        ) == 0
                        && start != 0
                    {
                        let mut info: MEMORY_BASIC_INFORMATION = zeroed();
                        if VirtualQuery(start as *const c_void, &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) != 0
                            && info.Type != MEM_IMAGE
                        {
                            return Some(format!(
                                "thread {} started at {start:#x}, outside every program file (put there by another process?)",
                                entry.th32ThreadID
                            ));
                        }
                    }
                }
                more = Thread32Next(snapshot.0, &mut entry);
            }
        }
        None
    }

    /// A DLL loaded since the watch began from outside Windows' own folder and
    /// Chatty's: an injected one. (Windows loads its own DLLs late, from there.)
    fn new_module(known: &HashSet<String>) -> Option<String> {
        let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase() + "\\";
        let own_dir = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.to_string_lossy().to_lowercase() + "\\"));
        modules()
            .into_iter()
            .find(|path| !known.contains(path) && !path.starts_with(&system) && !own_dir.as_ref().is_some_and(|d| path.starts_with(d)))
            .map(|path| format!("a DLL loaded from {path}, outside Windows' own folder"))
    }

    pub fn foreign_code(known: &HashSet<String>) -> Option<String> {
        executable_unbacked_memory().or_else(injected_thread).or_else(|| new_module(known))
    }

    // --- handles to Chatty -----------------------------------------------------

    /// Access that reads or changes a process's memory, or gets it some other way.
    const MEMORY_ACCESS: u32 = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE;

    /// Every open handle on the system.
    fn handle_table() -> Option<Vec<HandleEntry>> {
        let mut size: usize = 4 << 20;
        loop {
            let mut buffer = vec![0u64; size / 8]; // 8-byte aligned
            let mut needed = 0u32;
            // SAFETY: the buffer is `size` bytes; the call writes at most that.
            let status = unsafe {
                NtQuerySystemInformation(SYSTEM_EXTENDED_HANDLE_INFORMATION, buffer.as_mut_ptr().cast(), size as u32, &mut needed)
            };
            if status == STATUS_INFO_LENGTH_MISMATCH {
                size = (needed as usize).max(size * 2) + (1 << 16);
                if size > 1 << 30 {
                    return None;
                }
                continue;
            }
            if status < 0 {
                return None;
            }
            // SYSTEM_HANDLE_INFORMATION_EX: count, reserved, then the entries.
            let count = buffer[0] as usize;
            let room = (size - 16) / size_of::<HandleEntry>();
            // SAFETY: the entries start 16 bytes in, and `room` of them fit.
            let entries =
                unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>().add(16).cast::<HandleEntry>(), count.min(room)) };
            return Some(entries.to_vec());
        }
    }

    /// The user a process runs as (a TOKEN_USER buffer; its first word points at the SID inside it).
    fn token_user(process: HANDLE) -> Option<Vec<usize>> {
        // SAFETY: a token opened for query only, read into a buffer of the size given, then closed.
        unsafe {
            let mut token = 0;
            if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
                return None;
            }
            let token = Owned(token);
            let mut buffer = vec![0usize; 64];
            let mut returned = 0;
            if GetTokenInformation(
                token.0,
                TOKEN_USER,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * size_of::<usize>()) as u32,
                &mut returned,
            ) == 0
            {
                return None;
            }
            Some(buffer)
        }
    }

    fn same_user(a: &[usize], b: &[usize]) -> bool {
        // SAFETY: both point at SIDs inside their own live buffers.
        unsafe { EqualSid(a[0] as *mut c_void, b[0] as *mut c_void) != 0 }
    }

    /// Processes of the same user, other than this one, holding a handle to
    /// this process with memory access, by process id. Processes of other
    /// users (SYSTEM: Windows itself, antivirus) are left out: they are outside
    /// what Chatty can defend against without a driver, and some open every
    /// process routinely.
    pub fn memory_handle_holders() -> BTreeMap<u32, String> {
        let mut found = BTreeMap::new();
        let own = std::process::id();
        // SAFETY: handles are opened only to query or duplicate, and closed by Owned.
        unsafe {
            let me = Owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, own));
            let (Some(table), Some(own_user)) = (handle_table(), token_user(GetCurrentProcess())) else { return found };
            let Some(mine) = table.iter().find(|e| e.UniqueProcessId == own as usize && e.HandleValue == me.0 as usize) else {
                return found;
            };
            // Where Windows still shows kernel addresses, the handle's object says
            // whom it opens; where it hides them (Windows 11 24H2, without
            // administrator rights), a copy of the handle is asked instead.
            let by_address = !mine.Object.is_null();
            let mut candidates: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
            for e in &table {
                if e.ObjectTypeIndex == mine.ObjectTypeIndex
                    && e.UniqueProcessId != own as usize
                    && e.GrantedAccess & MEMORY_ACCESS != 0
                    && (!by_address || e.Object == mine.Object)
                {
                    candidates.entry(e.UniqueProcessId as u32).or_default().push(e.HandleValue);
                }
            }
            let names: BTreeMap<u32, String> =
                processes().into_iter().map(|(pid, names)| (pid, names.into_iter().next().unwrap_or_default())).collect();
            for (pid, handles) in candidates {
                let mut holder = Owned(OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
                if holder.0 == 0 {
                    holder = Owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
                }
                if holder.0 == 0 || !token_user(holder.0).is_some_and(|user| same_user(&user, &own_user)) {
                    continue;
                }
                let holds_ours = by_address
                    || handles.iter().any(|&value| {
                        let mut copy = 0;
                        DuplicateHandle(holder.0, value as HANDLE, GetCurrentProcess(), &mut copy, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0)
                            != 0
                            && {
                                let copy = Owned(copy);
                                GetProcessId(copy.0) == own
                            }
                    });
                if holds_ours {
                    found.insert(pid, names.get(&pid).cloned().unwrap_or_else(|| "?".into()));
                }
            }
        }
        found
    }

    /// Who held such a handle when the watch began: the program that started
    /// Chatty (from creating it), its console host. They are trusted, by
    /// process id, rather than the parent being singled out: these handles
    /// were opened before Chatty narrowed its access list, every program
    /// started gets them, and whoever held them then could already have
    /// changed Chatty before the watch began. Only handles that appear later
    /// count as interference.
    pub fn holders() -> HashSet<u32> {
        memory_handle_holders().into_keys().collect()
    }

    /// A process that got such a handle since: e.g. by copying it out of one of
    /// those, which Chatty's narrowed access list cannot stop.
    pub fn foreign_handles(known: &HashSet<u32>) -> Option<String> {
        memory_handle_holders()
            .into_iter()
            .find(|(pid, _)| !known.contains(pid))
            .map(|(pid, name)| format!("{name} (process {pid}) holds a handle that can read or change Chatty's memory"))
    }
}

#[cfg(test)]
mod tests;
