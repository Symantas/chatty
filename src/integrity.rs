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
//! Each time, every check runs, and all they found is reported ([`Findings`]).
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
//!
//! The parts: `linux` and `windows` do the looking, `tools` knows the spy tools
//! by name, and `respond` stops Chatty.

use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

#[cfg(target_os = "linux")]
mod linux;
mod respond;
mod tools;
#[cfg(windows)]
mod windows;

pub use respond::{before_stop, tamper, TAMPER_EXIT};
pub use tools::{known_tool, EXTRA_TOOLS, KNOWN_TOOLS};

/// Set to 1 to allow debugging Chatty.
pub const ALLOW_DEBUGGING: &str = "CHATTY_ALLOW_DEBUGGING";
const INTERVAL: Duration = Duration::from_secs(2);
/// How long the other checks may still take once one has found something. They
/// need a fraction of it, unless whoever is tampering holds one of them up.
const REPORT_WITHIN: Duration = Duration::from_millis(500);

/// What the watchdog saw.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Finding {
    Debugger(String),
    CodeModified(String),
    ForeignCode(String),
    SecretModified,
    /// A known memory editor, debugger or injector is running on this computer.
    Interference(String),
    /// A program only goes by the name of such a tool, which any program can.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    ToolName(String),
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
            Finding::ToolName(what) => {
                write!(f, "a program on this computer goes by the name of a tool that reads or changes other programs' memory: {what}")
            }
            Finding::ForeignAccess(what) | Finding::Hardware(what) => f.write_str(what),
        }
    }
}

/// Everything one look of the watchdog found: one thing at least.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings(Vec<Finding>);

impl Findings {
    /// None if nothing was found. What was found twice counts once.
    fn new(all: Vec<Finding>) -> Option<Self> {
        let mut known = std::collections::HashSet::new(); // there may be very many, and the keys are not wiped yet
        let once: Vec<Finding> = all.into_iter().filter(|finding| known.insert(finding.clone())).collect();
        (!once.is_empty()).then_some(Findings(once))
    }

    pub fn all(&self) -> &[Finding] {
        &self.0
    }
}

impl From<Finding> for Findings {
    fn from(finding: Finding) -> Self {
        Findings(vec![finding])
    }
}

/// One finding as a sentence without its full stop; several as a list, a line each.
impl fmt::Display for Findings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// More would push the first ones off the screen.
        const SHOWN: usize = 10;
        // Other programs choose their own names: none may write to the terminal, or add a line here.
        let shown = |finding: &Finding| crate::protocol::printable(&finding.to_string(), 500);
        if let [only] = self.all() {
            return f.write_str(&shown(only));
        }
        write!(f, "{} signs of tampering", self.0.len())?;
        for finding in self.0.iter().take(SHOWN) {
            write!(f, "\n  - {}", shown(finding))?;
        }
        match self.0.len().saturating_sub(SHOWN) {
            0 => Ok(()),
            more => write!(f, "\n  - and {more} more"),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn allow_debugging() -> bool {
    std::env::var(ALLOW_DEBUGGING).is_ok_and(|v| v == "1")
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
        if let Some(watch) = lock(&WATCH).as_mut() {
            watch.holders = windows::holders();
        }
    }
    let _ = before;
}

pub fn watching_others() -> bool {
    OTHERS.load(Ordering::SeqCst)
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
        *lock(&MEM) = Some(file);
    }
}

/// Take the code baseline, check once, and start the watchdog.
pub(crate) fn start() {
    #[cfg(target_os = "linux")]
    let watch = {
        let Some(mem) = lock(&MEM).take() else {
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
    *lock(&WATCH) = Some(watch);
    respond::start_timers();
    check_and_stop();
    let _ = std::thread::Builder::new().name("chatty-watchdog".into()).spawn(|| loop {
        std::thread::sleep(INTERVAL);
        crate::hardening::protect_threads(); // those started since
        check_and_stop();
    });
}

/// Run every check once, and stop Chatty if any found something: also when
/// a check is held up after that, unlike [`check_now`].
pub fn check_and_stop() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    inspect(&mut |finding| {
        let mut all = lock(&seen);
        all.push(finding);
        if all.len() == 1 {
            drop(all);
            stop_soon(&seen);
        }
    });
    stop_for(&seen);
}

fn stop_for(seen: &Mutex<Vec<Finding>>) {
    let all = lock(seen).clone();
    if let Some(findings) = Findings::new(all) {
        tamper(findings);
    }
}

/// Stop Chatty for what is in `seen` by then, `REPORT_WITHIN` from now, should
/// the checks not be done before: a debugger can halt a thread of Chatty's that
/// holds a lock they need, and must not keep Chatty from stopping that way.
fn stop_soon(seen: &Arc<Mutex<Vec<Finding>>>) {
    let later = seen.clone();
    if !respond::REPORT.run_after(REPORT_WITHIN, move || stop_for(&later)) {
        stop_for(seen);
    }
}

/// Whether the watchdog is running in this process.
pub fn watching() -> bool {
    lock(&WATCH).is_some()
}

/// Which other programs could not be looked into, as a sentence without its
/// full stop. None if there are none.
pub fn not_inspected() -> Option<String> {
    #[cfg(target_os = "linux")]
    return linux::not_inspected();
    #[cfg(not(target_os = "linux"))]
    None
}

/// How many executable regions the watchdog checks.
pub fn code_regions() -> usize {
    lock(&WATCH).as_ref().map_or(0, |w| w.code.len())
}

/// Run every check once. An error is everything they found.
pub fn check_now() -> Result<(), Findings> {
    let mut all = Vec::new();
    inspect(&mut |finding| all.push(finding));
    Findings::new(all).map_or(Ok(()), Err)
}

/// Run every check once, and `report` each finding as it is made. Those that
/// need no lock come first: nothing in Chatty can hold them up.
fn inspect(report: &mut dyn FnMut(Finding)) {
    // Debugging on purpose: debuggers, the tools, their handles and breakpoints are expected.
    let debugging = allow_debugging();
    let others = !debugging && watching_others();
    if !debugging {
        debuggers().into_iter().map(Finding::Debugger).for_each(&mut *report);
    }
    if others {
        tools::running().into_iter().for_each(&mut *report);
    }
    if let Some(watch) = lock(&WATCH).as_ref() {
        #[cfg(target_os = "linux")]
        if others {
            linux::memory_holders().into_iter().map(Finding::ForeignAccess).for_each(&mut *report);
        }
        #[cfg(windows)]
        if others {
            windows::foreign_handles(&watch.holders).into_iter().map(Finding::ForeignAccess).for_each(&mut *report);
        }
        #[cfg(target_os = "linux")]
        linux::foreign_code(&watch.code).into_iter().map(Finding::ForeignCode).for_each(&mut *report);
        #[cfg(windows)]
        windows::foreign_code(&watch.modules).into_iter().map(Finding::ForeignCode).for_each(&mut *report);
        if !debugging {
            watch.code.iter().filter_map(|region| changed(watch, region)).map(Finding::CodeModified).for_each(&mut *report);
        }
    }
    if !crate::locked::verify_all() {
        report(Finding::SecretModified);
    }
    if !debugging {
        if let Err(finding) = crate::hardware::check() {
            report(finding);
        }
    }
}

/// Which code it is, if `region` is no longer (or never was) what was loaded.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
fn changed(watch: &Watch, region: &CodeRegion) -> Option<String> {
    if !region.pristine {
        return Some(format!("{}, already before Chatty started watching", region.name));
    }
    #[cfg(target_os = "linux")]
    let now = linux::hash(&watch.mem, region.start, region.end);
    #[cfg(windows)]
    let now = windows::hash(region.start, region.end);
    #[cfg(not(any(target_os = "linux", windows)))]
    let now: Option<[u8; 32]> = None;
    now.is_some_and(|now| now != region.hash).then(|| region.name.clone())
}

fn debuggers() -> Vec<String> {
    #[cfg(target_os = "linux")]
    return linux::tracers();
    #[cfg(windows)]
    return windows::debugger().into_iter().collect();
    #[cfg(not(any(target_os = "linux", windows)))]
    Vec::new()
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

#[cfg(test)]
mod tests;
