//! Detecting memory manipulation while Chatty runs.
//!
//! `hardening` makes Chatty's memory hard to reach; the kernel guard (`guard`)
//! makes it unreachable even for an administrator. This module notices when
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
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Finding::Debugger(who) => write!(f, "a debugger is attached to Chatty ({who})"),
            Finding::CodeModified(region) => write!(f, "Chatty's code was changed in memory ({region})"),
            Finding::ForeignCode(what) => write!(f, "foreign code appeared in Chatty's memory: {what}"),
            Finding::SecretModified => f.write_str("a key in Chatty's protected memory was changed"),
        }
    }
}

/// Stop Chatty after tampering: wipe the keys, say why, exit with `TAMPER_EXIT`.
pub fn tamper(finding: Finding) -> ! {
    crate::locked::wipe_all();
    // The full-screen app may own the terminal: give it back, so this is seen.
    if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        let _ = crossterm::terminal::disable_raw_mode();
        let _ = crossterm::execute!(std::io::stderr(), crossterm::terminal::LeaveAlternateScreen, crossterm::cursor::Show);
    }
    eprintln!(
        "\nchatty: {finding}.\nChatty wiped its keys from memory and stopped, so whoever did this cannot take them.\n\
         (To debug Chatty on purpose, set {ALLOW_DEBUGGING}=1.)"
    );
    std::process::exit(TAMPER_EXIT)
}

pub fn allow_debugging() -> bool {
    std::env::var(ALLOW_DEBUGGING).is_ok_and(|v| v == "1")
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
}

struct Watch {
    code: Vec<CodeRegion>,
    #[cfg(target_os = "linux")]
    mem: std::fs::File,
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
    let watch = Watch { code: windows::baseline() };
    #[cfg(not(any(target_os = "linux", windows)))]
    let watch = Watch { code: Vec::new() };
    *WATCH.lock().unwrap_or_else(|e| e.into_inner()) = Some(watch);
    if let Err(finding) = check_now() {
        tamper(finding);
    }
    let _ = std::thread::Builder::new().name("chatty-watchdog".into()).spawn(|| loop {
        std::thread::sleep(INTERVAL);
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
    let debugging = allow_debugging();
    if !debugging {
        if let Some(who) = debugger() {
            return Err(Finding::Debugger(who));
        }
    }
    {
        let watch = WATCH.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(watch) = watch.as_ref() {
            #[cfg(target_os = "linux")]
            if let Some(what) = linux::foreign_code(&watch.code) {
                return Err(Finding::ForeignCode(what));
            }
            if !debugging {
                for region in &watch.code {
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
        pub inode: u64,
        pub path: String,
    }

    pub fn parse_maps(text: &str) -> Vec<Mapping> {
        text.lines()
            .filter_map(|line| {
                let mut fields = line.splitn(6, ' ');
                let (range, perms, _offset, _dev, inode) = (fields.next()?, fields.next()?, fields.next()?, fields.next()?, fields.next()?);
                let path = fields.next().unwrap_or("").trim_start().to_owned();
                let (start, end) = range.split_once('-')?;
                Some(Mapping {
                    start: u64::from_str_radix(start, 16).ok()?,
                    end: u64::from_str_radix(end, 16).ok()?,
                    perms: perms.to_owned(),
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
            "[vdso]" | "[vsyscall]" => None,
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

    /// Every file-backed executable region now: Chatty and its libraries.
    pub fn baseline(mem: &std::fs::File) -> Vec<CodeRegion> {
        let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else { return Vec::new() };
        parse_maps(&maps)
            .into_iter()
            .filter(|m| executable(m) && file_backed(m))
            .filter_map(|m| {
                let hash = hash(mem, m.start, m.end)?;
                let name = m.path.rsplit('/').next().unwrap_or(&m.path).to_owned();
                Some(CodeRegion { start: m.start, end: m.end, inode: m.inode, name, hash })
            })
            .collect()
    }

    /// TracerPid in /proc/self/status.
    pub fn tracer_pid(status: &str) -> Option<u32> {
        let pid: u32 = status.lines().find_map(|l| l.strip_prefix("TracerPid:"))?.trim().parse().ok()?;
        (pid != 0).then_some(pid)
    }

    pub fn tracer() -> Option<String> {
        let pid = tracer_pid(&std::fs::read_to_string("/proc/self/status").ok()?)?;
        let name = std::fs::read_to_string(format!("/proc/{pid}/comm")).map(|n| n.trim().to_owned()).unwrap_or_else(|_| "?".into());
        Some(format!("process {pid}, {name}"))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use super::*;
    use crate::winapi::*;

    fn read_u8(base: *const u8, at: usize) -> u8 {
        // SAFETY: called only on our own loaded image's headers, which are mapped.
        unsafe { *base.add(at) }
    }

    fn read_u16(base: *const u8, at: usize) -> u16 {
        // SAFETY: called only on our own loaded image's headers, which are mapped.
        unsafe { std::ptr::read_unaligned(base.add(at) as *const u16) }
    }

    fn read_u32(base: *const u8, at: usize) -> u32 {
        // SAFETY: as above.
        unsafe { std::ptr::read_unaligned(base.add(at) as *const u32) }
    }

    /// The executable sections of Chatty's own image, from its PE headers.
    pub fn baseline() -> Vec<CodeRegion> {
        const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
        // SAFETY: the module handle of the process's own executable is its load address.
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as *const u8;
        if base.is_null() || read_u16(base, 0) != 0x5a4d {
            return Vec::new(); // no "MZ": not an image we understand
        }
        let nt = read_u32(base, 0x3c) as usize;
        if read_u32(base, nt) != 0x4550 {
            return Vec::new(); // no "PE\0\0"
        }
        let sections = read_u16(base, nt + 6) as usize;
        let optional = read_u16(base, nt + 20) as usize;
        let table = nt + 24 + optional;
        (0..sections.min(96))
            .filter_map(|i| {
                let header = table + 40 * i;
                if read_u32(base, header + 36) & IMAGE_SCN_MEM_EXECUTE == 0 {
                    return None;
                }
                let name: Vec<u8> = (0..8).map(|k| read_u8(base, header + k)).take_while(|&b| b != 0).collect();
                let start = base as u64 + read_u32(base, header + 12) as u64;
                let end = start + read_u32(base, header + 8) as u64;
                let hash = hash(start, end)?;
                Some(CodeRegion { start, end, inode: 0, name: String::from_utf8_lossy(&name).into_owned(), hash })
            })
            .collect()
    }

    pub fn hash(start: u64, end: u64) -> Option<[u8; 32]> {
        // SAFETY: an executable section of our own image, mapped for the life of the process.
        let bytes = unsafe { std::slice::from_raw_parts(start as *const u8, (end - start) as usize) };
        let mut hasher = Sha256::new();
        digest(bytes, &mut hasher);
        Some(hasher.finalize().into())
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
}

#[cfg(test)]
mod tests;
