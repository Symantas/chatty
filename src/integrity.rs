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
//! * **its own sight** (Linux): could it read what it needs in /proc, and did
//!   another program lower Chatty's limits? A look that saw nothing is a finding.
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
//! What Chatty does then depends on how much it proves ([`Strength`]): it stops
//! (wipes the keys in guarded memory, says what it saw and exits with status
//! 70), locks its screen, or tells you. To debug Chatty on purpose, build it with
//! `--features debugging` and set CHATTY_ALLOW_DEBUGGING=1: debugger and code checks are
//! then skipped (a breakpoint changes code), the others stay. A released Chatty has no such switch.
//!
//! No keys are unlocked while the watchdog does not work ([`working`]), and if it
//! stops looking later, a second thread or the chat itself (`heartbeat`) stops Chatty.
//!
//! Before keys are unlocked, `startup_risks` also names what may have injected
//! code at start-up (LD_PRELOAD and friends), and the CLI asks before going on.
//!
//! Limits: this runs inside Chatty, so an attacker with full control of the
//! process could switch the watchdog off before it looks again. It raises the
//! cost and catches the clumsy and the automatic; the kernel guard stops the rest.
//!
//! In a chat on Linux, the launcher looks at the other programs, as the process with your
//! keys may not: see `elsewhere` for how it hears what was found, and that nobody looks any more.
//!
//! The parts: `linux` and `windows` do the looking, `tools` knows the spy tools
//! by name, `respond` tells, locks or stops, `note` tells the next start what it was, and `heartbeat` watches the watchdog.

#[cfg(any(target_os = "linux", not(target_arch = "x86_64")))]
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

mod elsewhere;
mod heartbeat;
#[cfg(target_os = "linux")]
mod linux;
pub mod note;
#[cfg(target_os = "linux")]
pub(crate) use linux::{parse_maps, proc};
mod respond;
mod tools;
#[cfg(windows)]
mod windows;

#[cfg(any(target_os = "linux", windows))]
pub(crate) use elsewhere::{look_at_others, others_are_looked_at, seen_of_others};
pub use heartbeat::{still_looking, working};
pub use note::attack_note;
pub(crate) use note::{attack_note_here, forget_attack_note, leave_note_in};
#[cfg(any(target_os = "linux", windows))]
pub(crate) use note::{leave_note, noted_since};
#[cfg(windows)]
pub(crate) use respond::say_before_stop;
pub(crate) use respond::tell;
pub use respond::{before_stop, erase_on_debugger, on_lock, take_notices, tamper, OnLock, TAMPER_EXIT};
#[cfg(target_os = "linux")]
pub(crate) use respond::{give_back_terminal, stopping};
#[cfg(any(target_os = "linux", windows))]
pub(crate) use respond::{launcher_erases, DEBUGGED_EXIT};
pub use tools::{known_tool, EXTRA_TOOLS, KNOWN_TOOLS};
#[cfg(windows)]
pub(crate) use windows::{asking_windows, threads_now, threads_of_part};

/// Set to 1 to allow debugging Chatty, in one built with `--features debugging`. Any other ignores it.
pub const ALLOW_DEBUGGING: &str = "CHATTY_ALLOW_DEBUGGING";
pub(crate) const INTERVAL: Duration = Duration::from_secs(2);
/// How long the other checks may still take once one has found something. They
/// need a fraction of it, unless whoever is tampering holds one of them up. (Or
/// the computer is busy, as it may be with many tests at once: these wait longer
/// to hear all.)
const REPORT_WITHIN: Duration = Duration::from_millis(if cfg!(test) { 5000 } else { 500 });

/// How much a finding proves, and so what Chatty does. The weakest comes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    /// It may well be yours: Chatty tells you, and goes on.
    Notify,
    /// Something here could spy, but nothing shows that it reaches Chatty: the
    /// screen locks. Where none can, Chatty stops.
    Lock,
    /// Something reached Chatty, or can: it wipes its keys and stops.
    Stop,
}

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
    /// A device that was connected while Chatty is open, and that it goes on with.
    NewDevice(String),
    /// The kernel guard says that Chatty was being debugged or profiled when it looked.
    WatchedFromStart,
    /// The watchdog looks, but was kept from seeing all it needs to.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Blinded(String),
    /// The watchdog looked no more.
    WatchdogStopped,
    /// Another part of the chat ended because of what it found in itself.
    PartStopped(String),
}

impl Finding {
    /// docs/memory-protection.md says why each is what it is.
    pub fn strength(&self) -> Strength {
        match self {
            Finding::Debugger(_)
            | Finding::CodeModified(_)
            | Finding::ForeignCode(_)
            | Finding::SecretModified
            | Finding::ForeignAccess(_)
            | Finding::Hardware(_)
            | Finding::WatchedFromStart
            | Finding::Blinded(_)
            | Finding::WatchdogStopped
            | Finding::PartStopped(_) => Strength::Stop,
            Finding::Interference(_) => Strength::Lock,
            // Any program can take any name: what it does counts.
            Finding::ToolName(_) | Finding::NewDevice(_) => Strength::Notify,
        }
    }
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
            Finding::ForeignAccess(what) | Finding::Hardware(what) | Finding::NewDevice(what) => f.write_str(what),
            Finding::WatchedFromStart => {
                f.write_str("another program was already debugging or profiling Chatty when the kernel guard looked")
            }
            Finding::Blinded(how) => write!(f, "Chatty can no longer see whether something spies on it: {how}"),
            Finding::WatchdogStopped => f.write_str("the part of Chatty that watches for tampering was halted"),
            Finding::PartStopped(which) => write!(f, "{which} was changed or watched by another program"),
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

    /// That of the strongest.
    pub fn strength(&self) -> Strength {
        self.0.iter().map(Finding::strength).max().unwrap_or(Strength::Notify)
    }

    /// Those of at least this strength, if any.
    fn at_least(&self, strength: Strength) -> Option<Findings> {
        Findings::new(self.0.iter().filter(|finding| finding.strength() >= strength).cloned().collect())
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
    // (the name is in no program that ignores it, so that build.yml can look for it)
    #[cfg(feature = "debugging")]
    return std::env::var(ALLOW_DEBUGGING).is_ok_and(|v| v == "1");
    #[cfg(not(feature = "debugging"))]
    false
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

/// Whether the watchdog looks at the computer's devices, too.
static DEVICES: AtomicBool = AtomicBool::new(true);

/// For a part of Chatty that holds no keys: look at nothing but this process itself.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn watch_only_itself() {
    watch_others(false);
    DEVICES.store(false, Ordering::SeqCst);
}

/// Whether this is such a part. On Windows it runs in a container, which isn't shown its own threads: the launcher
/// looks at those, before there is a key holder and then as often as the watchdog (`parts::start`).
#[cfg(windows)]
fn is_part() -> bool {
    !DEVICES.load(Ordering::SeqCst)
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
    /// Modules loaded when the watch began (lower-case paths).
    #[cfg(windows)]
    modules: std::collections::HashSet<String>,
    /// Processes whose handles to Chatty with memory access are no finding (`windows::holders`).
    #[cfg(windows)]
    holders: std::collections::HashSet<windows::Holder>,
}

static WATCH: Mutex<Option<Watch>> = Mutex::new(None);

/// Take the code baseline, check once, and start the watchdog. If that cannot
/// be done, [`working`] says why from then on, and no keys are unlocked.
pub(crate) fn start() {
    heartbeat::set(begin());
}

/// Where Chatty's own code is in its program file, and how much room each part has in memory.
#[cfg(target_os = "linux")]
pub(crate) fn own_code() -> Vec<(u64, u64)> {
    linux::own_code()
}

fn begin() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    linux::can_compare()?;
    #[cfg(target_os = "linux")]
    let watch = Watch { code: linux::baseline()? };
    #[cfg(windows)]
    if !is_part() && !windows::sees_threads() {
        return Err("Windows does not show Chatty's own threads (NtQuerySystemInformation)".into());
    }
    #[cfg(windows)]
    let watch = Watch {
        code: windows::baseline()?,
        modules: windows::modules().into_iter().collect(),
        holders: if watching_others() { windows::holders() } else { Default::default() },
    };
    #[cfg(windows)]
    if watch.modules.is_empty() {
        return Err("Windows does not show which DLLs are loaded (CreateToolhelp32Snapshot, K32EnumProcessModules)".into());
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    let watch = Watch { code: Vec::new() };
    if cfg!(any(target_os = "linux", windows)) && watch.code.is_empty() {
        return Err("it cannot find Chatty's own code in memory".into());
    }
    *lock(&WATCH) = Some(watch);
    #[cfg(target_os = "linux")]
    linux::remember_limits();
    respond::start_timers();
    #[cfg(windows)]
    if !allow_debugging() && watching_others() {
        if let Some(found) = Findings::new(windows::foreign_thread_handles()?.into_iter().map(Finding::ForeignAccess).collect()) {
            respond::respond(&found);
        }
    }
    check_and_respond();
    heartbeat::beat();
    let watchdog = std::thread::Builder::new().name("chatty-watchdog".into()).spawn(|| loop {
        std::thread::sleep(INTERVAL);
        crate::hardening::protect_threads(); // those started since
        check_and_respond();
        heartbeat::beat();
    });
    watchdog.and_then(|_| heartbeat::watch()).map_err(|e| format!("the system refuses it a thread: {e}"))
}

/// Run every check once, and do what the findings call for: also when a check
/// is held up after that, unlike [`check_now`].
pub fn check_and_respond() {
    let _looking = lock(&elsewhere::LOOKING);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut waiting = false;
    inspect(&mut |finding| {
        let serious = finding.strength() > Strength::Notify;
        lock(&seen).push(finding);
        if serious && !waiting {
            waiting = true;
            respond_soon(&seen);
        }
    });
    let found = lock(&seen).clone(); // not locked while responding: `respond_soon` may want it
    if let Some(findings) = Findings::new(found) {
        respond::respond(&findings);
    }
}

/// Respond to what is in `seen` by then, `REPORT_WITHIN` from now, should the
/// checks not be done before: a debugger can halt a thread of Chatty's that
/// holds a lock they need, and must not keep Chatty from stopping that way.
/// What you are only told can wait until they are done.
fn respond_soon(seen: &Arc<Mutex<Vec<Finding>>>) {
    fn now(seen: &Mutex<Vec<Finding>>) {
        let so_far = Findings::new(lock(seen).clone());
        if let Some(serious) = so_far.and_then(|findings| findings.at_least(Strength::Lock)) {
            respond::respond(&serious);
        }
    }
    let later = seen.clone();
    if !respond::REPORT.run_after(REPORT_WITHIN, move || now(&later)) {
        now(seen);
    }
}

/// Whether the watchdog was started in this process, and runs.
pub fn watching() -> bool {
    heartbeat::started()
}

/// The known tools running now, if Chatty may look: no keys are unlocked next to them.
pub(crate) fn tools_running() -> Option<Findings> {
    if allow_debugging() || !watching_others() {
        return None;
    }
    if elsewhere::looks() {
        return elsewhere::tools_seen();
    }
    Findings::new(tools::running())?.at_least(Strength::Lock)
}

/// What the look at the other programs on this computer did not cover, as a
/// sentence without its full stop. Only to be shown: some of the system's own
/// programs can never be looked into.
pub fn not_inspected() -> Option<String> {
    #[cfg(target_os = "linux")]
    return linux::not_inspected();
    #[cfg(windows)]
    return windows::not_inspected();
    #[cfg(not(any(target_os = "linux", windows)))]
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
    let others = !debugging && watching_others() && !elsewhere::looks();
    if !debugging {
        debuggers().into_iter().map(Finding::Debugger).for_each(&mut *report);
        if crate::guard::watched() {
            report(Finding::WatchedFromStart);
        }
    }
    if others {
        tools::running().into_iter().for_each(&mut *report);
    }
    #[cfg(target_os = "linux")]
    linux::unseen().into_iter().map(Finding::Blinded).for_each(&mut *report);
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
            watch.code.iter().filter_map(changed).map(Finding::CodeModified).for_each(&mut *report);
        }
    }
    #[cfg(target_os = "linux")]
    linux::unseen().into_iter().map(Finding::Blinded).for_each(&mut *report); // since the last time
    if !crate::locked::verify_all() {
        report(Finding::SecretModified);
    }
    if !debugging && DEVICES.load(Ordering::SeqCst) {
        crate::hardware::check().into_iter().for_each(report);
    }
}

/// Which code it is, if `region` is no longer (or never was) what was loaded.
fn changed(region: &CodeRegion) -> Option<String> {
    if !region.pristine {
        return Some(format!("{}, already before Chatty started watching", region.name));
    }
    #[cfg(target_os = "linux")]
    let now = match linux::hash(region.start, region.end) {
        Err(e) if linux::still_there(region) => return Some(format!("{}: it can no longer be read, {e}", region.name)),
        now => now.ok(),
    };
    #[cfg(windows)]
    let now = match windows::hash(region.start, region.end) {
        None if windows::one_image(region.start, region.end) => return Some(format!("{}: it can no longer be read", region.name)),
        now => now,
    };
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
        // (a program built with musl, as those released are, loads no libraries, so many people's setting is no risk)
        if cfg!(target_env = "musl") {
            &["LD_PRELOAD", "LD_AUDIT"]
        } else {
            &["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"]
        }
    } else {
        &[]
    };
    for name in variables {
        if let Some(value) = std::env::var_os(name).filter(|v| !v.is_empty()) {
            let what = if name.ends_with("LIBRARY_PATH") {
                "has every program you start look for its libraries in"
            } else {
                "loads code into every program you start:"
            };
            risks.push(format!("{name} {what} {}", value.to_string_lossy()));
        }
    }
    // A library can hide the variable that brought it, but not that it is there.
    #[cfg(target_os = "linux")]
    risks.extend(
        linux::libraries_from_elsewhere().iter().map(|path| format!("a library from outside the system's folders is in Chatty: {path}")),
    );
    #[cfg(target_os = "linux")]
    risks.extend(linux::namespace_risk());
    // Those that come later are a finding of the watchdog.
    #[cfg(windows)]
    risks
        .extend(windows::libraries_from_elsewhere().iter().map(|path| format!("a DLL from outside Windows' folders is in Chatty: {path}")));
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/etc/ld.so.preload") {
        let libraries: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        if !libraries.is_empty() {
            risks.push(format!("/etc/ld.so.preload loads code into every program on this computer: {}", libraries.join(", ")));
        }
    }
    risks
}

/// What the hashes of [`CodeRegion`]s are made with, which are only ever compared with each other: BLAKE3 or SHA-256,
/// whichever is quicker on this kind of processor. Nobody can make other code with the same hash, with either.
#[cfg(target_arch = "x86_64")]
type CodeHasher = blake3::Hasher;
#[cfg(not(target_arch = "x86_64"))]
type CodeHasher = Sha256;

/// Code is read in parts of so many bytes, which stay in the processor's cache until they are hashed.
#[cfg(any(target_os = "linux", windows))]
const PART: usize = 128 << 10;

#[cfg(test)]
mod tests;
