// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the watchdog looks at on Windows.
#![allow(unsafe_code)]

use super::*;
use crate::winapi::*;
use std::collections::{BTreeMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::null_mut;
use std::sync::atomic::AtomicUsize;
use std::sync::LazyLock;
use std::time::Instant;
use windows_sys::Wdk::System::Threading::{NtQueryInformationThread, ThreadQuerySetWin32StartAddress};
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, HMODULE};
use windows_sys::Win32::System::Memory::VirtualQueryEx;
use windows_sys::Win32::System::ProcessStatus::{
    K32EnumProcessModules, K32GetModuleFileNameExW, K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::Threading::THREAD_QUERY_INFORMATION;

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
            // One that can't be read is not as it was loaded.
            let (hash, pristine) = hash(start, end).map_or(([0; 32], false), |hash| (hash, true));
            regions.push(CodeRegion { start, end, inode: 0, name: format!("{module} {name}"), hash, pristine });
        }
        Some(regions)
    };
    sections().unwrap_or_default()
}

/// Whether the code at `start..end`, which was just read, is as it was loaded from its file. Windows
/// has one copy of a program's pages for all who run it; whoever writes to one gets a copy of it alone.
fn as_loaded(start: u64, end: u64) -> bool {
    const PAGE: u64 = 4096;
    let mut pages: Vec<_> = (start & !(PAGE - 1)..end)
        .step_by(PAGE as usize)
        .map(|at| PSAPI_WORKING_SET_EX_INFORMATION { VirtualAddress: at as *mut c_void, ..Default::default() })
        .collect();
    let size = size_of_val(&pages[..]) as u32;
    // SAFETY: asks about our own pages; the answers go to the same list, of the size given.
    if unsafe { K32QueryWorkingSetEx(GetCurrentProcess(), pages.as_mut_ptr().cast(), size) } == 0 {
        return false;
    }
    // Bit 0: in memory, so that the others count. Bit 15: shared. (One that is not in memory any more was not
    // written to: that copy would have to go to the swap file, moments after it was read.)
    // SAFETY: both views of the answer are plain numbers.
    pages.iter().map(|page| unsafe { page.VirtualAttributes.Flags }).all(|flags| flags & 1 == 0 || flags & (1 << 15) != 0)
}

/// Whether `start..end` is all committed memory of one loaded image.
pub fn one_image(start: u64, end: u64) -> bool {
    let mut at = start;
    let mut image = None;
    while at < end {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: VirtualQuery only describes our address space, into a struct we own.
        if unsafe { VirtualQuery(at as *const c_void, &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) } == 0
            || info.State != MEM_COMMIT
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
    let mut hasher = CodeHasher::new();
    let mut buffer = vec![0u8; ((end.saturating_sub(start)) as usize).min(PART)];
    let mut at = start;
    while at < end {
        let n = ((end - at) as usize).min(buffer.len());
        if !read_own(at, &mut buffer[..n]) {
            return None; // unloaded: nothing to compare
        }
        hasher.update(&buffer[..n]);
        at += n as u64;
    }
    Some(hasher.finalize().into())
}

/// Every module loaded in this process: (load address, path).
///
/// Two ways, as Windows may refuse the first to a process in a container (see `sandbox`).
fn module_list() -> Vec<(u64, String)> {
    let found = module_snapshot();
    if found.is_empty() {
        modules_by_handle()
    } else {
        found
    }
}

/// By our own handle, which needs no view of the system.
fn modules_by_handle() -> Vec<(u64, String)> {
    let mut modules = vec![null_mut(); 1024];
    let (size, mut needed) = (size_of_val(&modules[..]) as u32, 0);
    // SAFETY: a handle that is always valid, to this process; at most `size` bytes are written to the list.
    if unsafe { K32EnumProcessModules(GetCurrentProcess(), modules.as_mut_ptr(), size, &mut needed) } == 0 || needed > size {
        return Vec::new();
    }
    modules.truncate(needed as usize / size_of::<HMODULE>());
    let named = |module: HMODULE| {
        let mut path = [0u16; 1024];
        // SAFETY: a module of ours; at most as many characters as there is room for are written.
        let length = unsafe { K32GetModuleFileNameExW(GetCurrentProcess(), module, path.as_mut_ptr(), path.len() as u32) };
        (length != 0).then(|| (module as u64, from_wide(&path)))
    };
    modules.into_iter().filter_map(named).collect()
}

fn module_snapshot() -> Vec<(u64, String)> {
    let mut out = Vec::new();
    // SAFETY: a module snapshot of our own process, walked with a correctly sized entry.
    unsafe {
        let snapshot = Owned(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0));
        if !snapshot.is_open() {
            return out;
        }
        let mut entry = MODULEENTRY32W { dwSize: size_of::<MODULEENTRY32W>() as u32, ..Default::default() };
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
/// a hook in any of them changes its hash. Chatty's own must not have been changed before, either.
/// (In Windows' DLLs, security software may do that to every program there is.)
/// An error: Chatty's own code can't be found, so neither whether it changes.
pub fn baseline() -> Result<Vec<CodeRegion>, String> {
    let mut code = Vec::new();
    for (at, (base, path)) in module_list().into_iter().enumerate() {
        let mut regions = image_code(base, path.rsplit('\\').next().unwrap_or(&path));
        if at == 0 {
            if regions.is_empty() {
                return Err("it cannot read Chatty's own code in memory (ReadProcessMemory, VirtualQuery)".into());
            }
            regions.iter_mut().for_each(|region| region.pristine &= as_loaded(region.start, region.end));
        }
        // (a DLL may keep some of its own closed, as a few do to protect it)
        code.extend(regions.into_iter().filter(|region| at == 0 || region.pristine));
    }
    Ok(code)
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

/// Every process, as it is now: (id, [program file name]).
pub fn processes() -> Vec<(u32, Vec<String>)> {
    let mut last = lock(&RUNNING);
    running(&mut last, |_| false).map(|now| now.programs.iter().map(|(&id, name)| (id, vec![name.clone()])).collect()).unwrap_or_default()
}

/// The program file names of all processes, those with these numbers among them, if they still run.
fn names_of<'a>(mut processes: impl Iterator<Item = &'a u32>) -> BTreeMap<u32, String> {
    let mut last = lock(&RUNNING);
    let recent = |last: &Running| last.at.elapsed() < INTERVAL / 2 && processes.all(|id| last.programs.contains_key(id));
    running(&mut last, recent).map(|now| now.programs.clone()).unwrap_or_default()
}

/// Executable memory that no program file backs: shellcode, a manually
/// mapped DLL. Chatty makes none itself (and cannot: Arbitrary Code Guard).
fn executable_unbacked_memory() -> Vec<String> {
    const EXECUTABLE: u32 = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    let mut found = Vec::new();
    let mut address: usize = 0;
    loop {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: VirtualQuery only describes our address space, into a struct we own.
        if unsafe { VirtualQuery(address as *const c_void, &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) } == 0 {
            return found;
        }
        let base = info.BaseAddress as usize;
        if info.State == MEM_COMMIT && info.Protect & EXECUTABLE != 0 && (info.Type == MEM_PRIVATE || info.Type == MEM_MAPPED) {
            found.push(format!("{base:#x} ({} bytes) is executable but no program file backs it (injected code?)", info.RegionSize));
        }
        match base.checked_add(info.RegionSize) {
            Some(next) if next > address => address = next,
            _ => return found,
        }
    }
}

/// What Windows writes for each process (SYSTEM_PROCESS_INFORMATION, of which windows-sys leaves the
/// number unnamed), and right after it for each of its threads (SYSTEM_EXTENDED_THREAD_INFORMATION, missing there).
#[allow(non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcessEntry {
    NextEntryOffset: u32,
    NumberOfThreads: u32,
    Times: [i64; 6],
    ImageName: [usize; 2],
    BasePriority: i32,
    UniqueProcessId: usize,
    InheritedFromUniqueProcessId: usize,
    HandleCount: u32,
    SessionId: u32,
    UniqueProcessKey: usize,
    Memory: [usize; 12],
    Transfers: [i64; 6],
}

#[allow(non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct ThreadEntry {
    Times: [i64; 3],
    WaitTime: u32,
    StartAddress: usize,
    UniqueProcess: usize,
    UniqueThread: usize,
    State: [u32; 5],
    StackBase: usize,
    StackLimit: usize,
    Win32StartAddress: usize,
    TebBase: usize,
    Reserved: [usize; 3],
}

/// Where a thread started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    At(usize),
    /// Neither Windows' table nor the thread itself says so: whoever makes one in Chatty also chooses its access list.
    Hidden,
}

/// Our threads: the number of each, and where it started.
fn thread_starts() -> Option<Vec<(usize, Start)>> {
    thread_starts_of(std::process::id())
}

/// The threads of a process, by the table of all processes, for which no thread has to be opened. A newer Windows (seen with 11
/// 26H2) leaves the addresses in it empty for ordinary programs: then each thread is asked.
fn thread_starts_of(process_id: u32) -> Option<Vec<(usize, Start)>> {
    let told = |(id, start)| match start {
        0 => ask_start(id).map(|start| (id, start)),
        start => Some((id, Start::At(start))),
    };
    Some(thread_table(process_id, INTERVAL / 2)?.into_iter().filter_map(told).collect())
}

/// Where the thread `id` started, asked of itself. None: it has ended meanwhile.
fn ask_start(id: usize) -> Option<Start> {
    // SAFETY: only for asking; Owned closes it.
    let thread = Owned(unsafe { OpenThread(THREAD_QUERY_INFORMATION, 0, id as u32) });
    if !thread.is_open() {
        let gone = std::io::Error::last_os_error().raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32);
        return (!gone).then_some(Start::Hidden);
    }
    let mut start = 0usize;
    // SAFETY: an open thread, and room for one address, with its size.
    let status = unsafe {
        NtQueryInformationThread(thread.0, ThreadQuerySetWin32StartAddress, (&raw mut start).cast(), size_of::<usize>() as u32, null_mut())
    };
    Some(if status >= 0 && start != 0 { Start::At(start) } else { Start::Hidden })
}

/// What runs on this computer.
struct Running {
    /// When Windows was asked.
    at: Instant,
    /// The program file name of each process, by its number.
    programs: BTreeMap<u32, String>,
    /// The threads of all processes, each as its process, its number and where it started.
    threads: Vec<(usize, usize, usize)>,
}

/// The last answer. Windows takes a while to give it, and one look needs it for several things (the launcher's for each part).
static RUNNING: Mutex<Option<Running>> = Mutex::new(None);

/// The last answer if that is `good` enough, or else a new one.
fn running(last: &mut Option<Running>, good: impl FnOnce(&Running) -> bool) -> Option<&Running> {
    if !last.as_ref().is_some_and(good) {
        *last = Some(all_running()?);
    }
    last.as_ref()
}

/// The threads of the process, by a table that is no older than `at_most`: the number of each, and where it started.
fn thread_table(process_id: u32, at_most: Duration) -> Option<Vec<(usize, usize)>> {
    let mut last = lock(&RUNNING);
    // SAFETY: plain numbers.
    let me = unsafe { (GetProcessId(GetCurrentProcess()) == process_id).then(|| GetCurrentThreadId() as usize) };
    // (one without this process, or without the thread that asks for its own, is from before it started)
    let has = |&(process, id, _): &(usize, usize, usize)| process == process_id as usize && me.is_none_or(|me| me == id);
    let all = &running(&mut last, |last| last.at.elapsed() < at_most && last.threads.iter().any(has))?.threads;
    let own: Vec<_> = all.iter().filter(|(process, ..)| *process == process_id as usize).map(|&(_, id, start)| (id, start)).collect();
    (!own.is_empty()).then_some(own)
}

/// The numbers of the threads that the process has now.
pub(crate) fn threads_now(process_id: u32) -> Option<Vec<u32>> {
    Some(thread_table(process_id, Duration::ZERO)?.into_iter().map(|(id, _)| id as u32).collect())
}

fn all_running() -> Option<Running> {
    const EXTENDED_PROCESSES: SYSTEM_INFORMATION_CLASS = 57; // SystemExtendedProcessInformation
    static ROOM: AtomicUsize = AtomicUsize::new(1 << 20);
    let mut found = Running { at: Instant::now(), programs: BTreeMap::new(), threads: Vec::new() };
    let table = system_table(EXTENDED_PROCESSES, &ROOM)?;
    let size = size_of_val(&table[..]);
    // The name of a program: how long it is, in bytes, and where Windows wrote it, which is in the table.
    let name = |[length, from]: [usize; 2]| {
        let length = length & 0xffff;
        let at = from.checked_sub(table.as_ptr() as usize).filter(|at| at.checked_add(length).is_some_and(|end| end <= size))?;
        // SAFETY: characters that lie within the table, which are plain numbers.
        let letter = |i| unsafe { table.as_ptr().cast::<u8>().add(at).cast::<u16>().add(i).read_unaligned() };
        Some(String::from_utf16_lossy(&(0..length / 2).map(letter).collect::<Vec<u16>>()))
    };
    let mut at = 0;
    while at + size_of::<ProcessEntry>() <= size {
        // SAFETY: an entry that lies within the table, of plain numbers.
        let process = unsafe { table.as_ptr().cast::<u8>().add(at).cast::<ProcessEntry>().read_unaligned() };
        let threads = at + size_of::<ProcessEntry>();
        let count = (process.NumberOfThreads as usize).min((size - threads) / size_of::<ThreadEntry>());
        found.programs.insert(process.UniqueProcessId as u32, name(process.ImageName).unwrap_or_default());
        found.threads.extend((0..count).map(|i| {
            // SAFETY: `count` such entries of plain numbers fit into the table after the process.
            let thread = unsafe { table.as_ptr().cast::<u8>().add(threads).cast::<ThreadEntry>().add(i).read_unaligned() };
            (process.UniqueProcessId, thread.UniqueThread, thread.Win32StartAddress)
        }));
        if process.NextEntryOffset == 0 {
            break;
        }
        at += process.NextEntryOffset as usize;
    }
    Some(found)
}

/// By process, its threads that hide where they started, and since when.
static HIDDEN: Mutex<BTreeMap<u32, BTreeMap<usize, Instant>>> = Mutex::new(BTreeMap::new());

/// Whether Windows says where our threads started.
pub fn sees_threads() -> bool {
    // SAFETY: a plain number.
    let own = unsafe { GetCurrentThreadId() } as usize;
    thread_starts().is_some_and(|threads| threads.iter().any(|&(id, start)| id == own && start != Start::Hidden))
}

/// Threads of ours that started outside every program file: those another
/// process created in Chatty (CreateRemoteThread into shellcode).
///
/// A part in a container is not shown its threads: there the launcher looks ([`threads_of_part`]).
fn injected_threads() -> Vec<String> {
    // SAFETY: a handle that is always valid, to this process.
    outside_programs(unsafe { GetCurrentProcess() }, thread_starts().unwrap_or_default())
}

/// See whether a thread was put into the part that `process` opens, and close its threads to other programs.
/// An error: that, or why it can't be told.
pub(crate) fn threads_of_part(process: HANDLE) -> Result<(), String> {
    // SAFETY: only asks which process it is.
    let id = unsafe { GetProcessId(process) };
    if let Some(threads) = thread_table(id, INTERVAL / 2) {
        crate::hardening::windows::close_these(threads.into_iter().map(|(id, _)| id as u32));
    }
    let threads = thread_starts_of(id).filter(|threads| !threads.is_empty());
    let threads = threads.ok_or("Windows does not show the part's threads (NtQuerySystemInformation)")?;
    match outside_programs(process, threads) {
        found if found.is_empty() => Ok(()),
        found => Err(found.join("; ")),
    }
}

/// Those of `threads` that started outside every program file loaded in `process`.
/// And those that hide where they started, if they still do after a while: Windows itself puts one into Chatty for a moment when
/// you press Ctrl-C or close a console.
fn outside_programs(process: HANDLE, threads: Vec<(usize, Start)>) -> Vec<String> {
    // SAFETY: only asks which process it is.
    let process_id = unsafe { GetProcessId(process) };
    let mut all = lock(&HIDDEN);
    let before = all.remove(&process_id).unwrap_or_default();
    let hidden = threads.iter().filter(|(_, start)| *start == Start::Hidden);
    let hidden: BTreeMap<_, _> = hidden.map(|(id, _)| (*id, before.get(id).copied().unwrap_or_else(Instant::now))).collect();
    all.insert(process_id, hidden.clone());
    drop(all);
    let too_long = |id: usize| hidden.get(&id).is_some_and(|since| since.elapsed() >= INTERVAL / 2);
    let outside = |start: usize| {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: only describes the address space of that process, into a struct we own.
        let answered = unsafe { VirtualQueryEx(process, start as *const c_void, &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) } != 0;
        answered && info.Type != MEM_IMAGE
    };
    threads
        .into_iter()
        .filter_map(|(id, start)| match start {
            Start::At(start) if outside(start) => {
                Some(format!("thread {id} started at {start:#x}, outside every program file (put there by another process?)"))
            }
            Start::Hidden if too_long(id) => Some(format!("thread {id} hides where it started (put there by another process?)")),
            _ => None,
        })
        .collect()
}

/// Folders within Windows' own that ordinary users can write to, lower case.
const OPEN_TO_ALL: &[&str] = &[
    r"tasks\",
    r"tasks_migrated\",
    r"com\dmp\",
    r"fxstmp\",
    r"microsoft\crypto\",
    r"spool\drivers\color\",
    r"spool\printers\",
    r"spool\servers\",
];

/// Whether the DLL at `path` (lower case) is where Windows, in the folder
/// `windows`, keeps its own, and only an administrator can put one.
fn windows_own(path: &str, windows: &str) -> bool {
    let Some(inside) = path.strip_prefix(windows).and_then(|rest| rest.strip_prefix('\\')) else { return false };
    if inside.split('\\').any(|part| part == "..") {
        return false;
    }
    inside.starts_with(r"winsxs\")
        || [r"system32\", r"syswow64\"]
            .iter()
            .filter_map(|folder| inside.strip_prefix(folder))
            .any(|rest| !OPEN_TO_ALL.iter().any(|open| rest.starts_with(open)))
}

/// What Windows loads to ask for administrator rights.
#[derive(Default)]
struct Asked {
    /// How many such questions are open.
    open: usize,
    /// The DLLs that came with them (lower-case paths). They stay loaded.
    modules: HashSet<String>,
}

static ASKED: LazyLock<Mutex<Asked>> = LazyLock::new(Mutex::default);

/// To ask for administrator rights, Windows may load DLLs of other Microsoft
/// programs into Chatty (OneDrive's, Defender's), from their own folders. While
/// this is held they are no finding, as long as Windows lets only DLLs signed
/// by Microsoft load.
pub struct AskingWindows(());

pub fn asking_windows() -> AskingWindows {
    lock(&ASKED).open += 1;
    AskingWindows(())
}

impl Drop for AskingWindows {
    fn drop(&mut self) {
        let mut asked = lock(&ASKED);
        // Those that the watchdog has not seen yet.
        if only_microsoft_dlls() {
            asked.modules.extend(modules());
        }
        asked.open -= 1;
    }
}

/// Whether Windows refuses DLLs not signed by Microsoft here (see `hardening`):
/// asked of Windows, as setting that rule may have failed.
fn only_microsoft_dlls() -> bool {
    let mut flags = 0u32;
    // SAFETY: this policy is a single DWORD of flags, written to one of that size.
    let answered =
        unsafe { GetProcessMitigationPolicy(GetCurrentProcess(), ProcessSignaturePolicy, (&mut flags as *mut u32).cast(), 4) } != 0;
    answered && flags & 1 != 0 // MicrosoftSignedOnly
}

/// DLLs loaded since the watch began from outside Windows' own folders, and
/// Chatty's if only an administrator can change that: injected ones. (Windows
/// loads its own DLLs late, from there.)
fn new_modules(known: &HashSet<String>) -> Vec<String> {
    let mut asked = lock(&ASKED);
    let now = modules();
    if now.is_empty() {
        return vec!["something hides which DLLs are loaded: Windows shows none".into()];
    }
    let new: Vec<String> = now.into_iter().filter(|path| !known.contains(path) && !asked.modules.contains(path)).collect();
    if new.is_empty() {
        return new;
    }
    let windows = windows_folder().map(|folder| folder.to_string_lossy().to_lowercase());
    let own = std::env::current_exe().ok().filter(|_| !is_part() && crate::lockdown::running_locked()); // (a part can't ask that)
    let own = own.and_then(|exe| exe.parent().map(|folder| folder.to_string_lossy().to_lowercase() + "\\"));
    let foreign: Vec<String> = new
        .into_iter()
        .filter(|path| !windows.as_ref().is_some_and(|w| windows_own(path, w)) && !own.as_ref().is_some_and(|o| path.starts_with(o)))
        .collect();
    if asked.open > 0 && only_microsoft_dlls() {
        asked.modules.extend(foreign);
        return Vec::new();
    }
    foreign.into_iter().map(|path| format!("a DLL loaded from {path}, outside Windows' own folders")).collect()
}

/// DLLs in Chatty now that are neither Windows' own nor Chatty itself.
pub fn libraries_from_elsewhere() -> Vec<String> {
    let windows = windows_folder().map(|folder| folder.to_string_lossy().to_lowercase());
    // (The program itself comes first.)
    modules().into_iter().skip(1).filter(|path| !windows.as_ref().is_some_and(|w| windows_own(path, w))).collect()
}

pub fn foreign_code(known: &HashSet<String>) -> Vec<String> {
    [executable_unbacked_memory(), injected_threads(), new_modules(known)].concat()
}

// --- handles to Chatty -----------------------------------------------------

/// Access that reads or changes a process's memory, or gets it some other way: by a copy of the
/// process, or by a new access list for it.
const MEMORY_ACCESS: u32 = PROCESS_VM_READ
    | PROCESS_VM_WRITE
    | PROCESS_VM_OPERATION
    | PROCESS_CREATE_THREAD
    | PROCESS_DUP_HANDLE
    | PROCESS_CREATE_PROCESS
    | WRITE_DAC
    | WRITE_OWNER;

/// Access that makes a thread run something else, or tells what it works with.
const THREAD_ACCESS: u32 =
    THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SET_THREAD_TOKEN | THREAD_DIRECT_IMPERSONATION | WRITE_DAC | WRITE_OWNER;

/// What Windows writes for each open handle on the system
/// (SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX, missing in windows-sys).
#[allow(non_snake_case)]
#[repr(C)]
#[derive(Clone, Copy)]
struct HandleEntry {
    Object: *mut c_void,
    UniqueProcessId: usize,
    HandleValue: usize,
    GrantedAccess: u32,
    CreatorBackTraceIndex: u16,
    ObjectTypeIndex: u16,
    HandleAttributes: u32,
    Reserved: u32,
}

/// One of Windows' own tables, whole, in memory aligned for its entries. `room` is how many bytes to begin with, and then what the next
/// one will need: Windows makes all of a table again for each try, and memory that is too large costs time as well.
fn system_table(class: SYSTEM_INFORMATION_CLASS, room: &AtomicUsize) -> Option<Vec<u64>> {
    const SPARE: usize = 1 << 16;
    let mut size = room.load(Ordering::Relaxed);
    loop {
        let mut buffer = vec![0u64; size / 8];
        let mut needed = 0u32;
        // SAFETY: the buffer is `size` bytes; the call writes at most that.
        let status = unsafe { NtQuerySystemInformation(class, buffer.as_mut_ptr().cast(), size as u32, &mut needed) };
        let needed = needed as usize;
        if status == STATUS_INFO_LENGTH_MISMATCH {
            size = (needed.max(size * 2) + SPARE) & !7;
            if size > 1 << 30 {
                return None;
            }
            continue;
        }
        if status >= 0 && needed != 0 {
            room.store((needed + needed / 16 + SPARE) & !7, Ordering::Relaxed);
        }
        return (status >= 0).then_some(buffer);
    }
}

/// Every open handle on the system: SYSTEM_HANDLE_INFORMATION_EX, which is their count, a reserved number, then the entries.
struct Handles(Vec<u64>);

impl Handles {
    fn all(&self) -> &[HandleEntry] {
        let count = self.0[0] as usize;
        let room = (size_of_val(&self.0[..]) - 16) / size_of::<HandleEntry>();
        // SAFETY: the entries start 16 bytes in, and `room` of them fit. They are plain numbers, aligned as those of the table are.
        unsafe { std::slice::from_raw_parts(self.0.as_ptr().cast::<u8>().add(16).cast::<HandleEntry>(), count.min(room)) }
    }
}

fn handle_table() -> Option<Handles> {
    const EXTENDED_HANDLES: SYSTEM_INFORMATION_CLASS = 64; // SystemExtendedHandleInformation
    static ROOM: AtomicUsize = AtomicUsize::new(4 << 20);
    system_table(EXTENDED_HANDLES, &ROOM).map(Handles)
}

/// A process, told apart from a later one that Windows gave the same number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Holder {
    pub pid: u32,
    /// When it started, as Windows counts time.
    pub started: u64,
}

impl Holder {
    /// The process `pid`, open as `process`. None if Windows does not say when it started.
    fn of(pid: u32, process: HANDLE) -> Option<Holder> {
        let [mut created, mut ended, mut kernel, mut user] = [FILETIME::default(); 4];
        // SAFETY: four times written to four of our own.
        let answered = unsafe { GetProcessTimes(process, &mut created, &mut ended, &mut kernel, &mut user) } != 0;
        answered.then(|| Holder { pid, started: u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime) })
    }
}

/// A process of the same user that holds a handle to this one with memory access.
#[derive(Debug)]
pub struct Found {
    holder: Holder,
    name: String,
    /// It can open any process at any time, by a right that only an administrator's programs have.
    opens_everything: bool,
}

/// What a look at the open handles found.
#[derive(Debug, Default)]
pub struct Holders {
    /// Those processes, other than this one, by number.
    pub found: BTreeMap<u32, Found>,
    /// Processes that may hold one, but could not be looked into, by name.
    pub unseen: BTreeMap<u32, String>,
    /// Why nothing could be looked at, if so.
    pub blind: Option<&'static str>,
}

/// Whether the handle `value` of the process `holder` opens this process. None if that cannot be told.
fn opens_us(holder: HANDLE, value: usize) -> Option<bool> {
    let mut copy = null_mut();
    // SAFETY: the copy can only ask questions, and is closed by Owned.
    unsafe {
        if DuplicateHandle(holder, value as HANDLE, GetCurrentProcess(), &mut copy, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0) == 0 {
            return match GetLastError() {
                // Closed meanwhile; or it opens a process that does not let us ask (Chatty itself lets everyone).
                ERROR_INVALID_HANDLE | ERROR_ACCESS_DENIED => Some(false),
                _ => None,
            };
        }
        let copy = Owned(copy);
        match GetProcessId(copy.0) {
            0 => None,
            pid => Some(pid == std::process::id()),
        }
    }
}

/// Who holds a handle to this process with memory access. Processes that are
/// known to be another user's (SYSTEM: Windows itself, antivirus) are left out:
/// they are outside what Chatty can defend against without a driver, and some
/// open every process routinely.
pub fn memory_handle_holders() -> Holders {
    let mut holders = Holders::default();
    let own = std::process::id();
    let blind = |why| Holders { blind: Some(why), ..Holders::default() };
    // SAFETY: handles are opened only to query or duplicate, and closed by Owned.
    unsafe {
        let me = Owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, own));
        if !me.is_open() {
            return blind("Chatty cannot open itself");
        }
        let Some(own_user) = User::of(GetCurrentProcess()) else { return blind("Windows does not say which user Chatty runs as") };
        let Some(table) = handle_table() else { return blind("Windows does not show the open handles") };
        let Some(mine) = table.all().iter().find(|e| e.UniqueProcessId == own as usize && e.HandleValue == me.0 as usize) else {
            return blind("Windows does not show Chatty's own handles");
        };
        // Where Windows still shows kernel addresses, the handle's object says
        // whom it opens; where it hides them (Windows 11 24H2, without
        // administrator rights), a copy of the handle is asked instead.
        let by_address = !mine.Object.is_null();
        let mut candidates: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for e in table.all() {
            if e.ObjectTypeIndex == mine.ObjectTypeIndex
                && e.UniqueProcessId != own as usize
                && e.GrantedAccess & MEMORY_ACCESS != 0
                && (!by_address || e.Object == mine.Object)
            {
                candidates.entry(e.UniqueProcessId as u32).or_default().push(e.HandleValue);
            }
        }
        let names = names_of(candidates.keys());
        if names.is_empty() {
            return blind("Windows does not show the running programs");
        }
        for (pid, handles) in candidates {
            let mut holder = Owned(OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
            let can_copy = holder.is_open();
            if !can_copy {
                holder = Owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
            }
            if !holder.is_open() && !names.contains_key(&pid) {
                continue; // ended since
            }
            let name = names.get(&pid).cloned().unwrap_or_else(|| "?".into());
            let (user, process) = match holder.is_open() {
                true => (User::of(holder.0), Holder::of(pid, holder.0)),
                false => (None, None),
            };
            let (Some(user), Some(process)) = (user, process) else {
                holders.unseen.insert(pid, name);
                continue;
            };
            if user != own_user {
                continue;
            }
            let answers: Vec<Option<bool>> = match (by_address, can_copy) {
                (true, _) => vec![Some(true)],
                (false, true) => handles.iter().map(|&value| opens_us(holder.0, value)).collect(),
                (false, false) => vec![None],
            };
            if answers.contains(&Some(true)) {
                holders.found.insert(pid, Found { holder: process, name, opens_everything: opens_everything(holder.0) });
            } else if answers.contains(&None) {
                holders.unseen.insert(pid, name);
            }
        }
    }
    holders
}

/// The programs whose handles are no finding, by process id and start time,
/// as the watch begins.
///
/// Where the starter made this Chatty, nobody could open it, and the starter gave its own
/// handle up: any there is was taken from it in that moment, and is a finding.
/// Only of an administrator's program that has turned on the right to debug all others it proves
/// nothing: that gets past every access list at any time (Process Explorer opens every process there is).
///
/// Otherwise all of them: these handles were opened before Chatty narrowed its access list, every
/// program started gets them (the one that started Chatty has one, and its console host), and whoever
/// held them then could already have changed Chatty before the watch began. Only handles that
/// appear later count as interference. `layers` names what is missing then.
pub fn holders() -> HashSet<Holder> {
    let all = crate::starter::closed_from_start() != Some(Ok(()));
    memory_handle_holders().found.into_values().filter(|found| all || found.opens_everything).map(|found| found.holder).collect()
}

/// The processes that have such a handle and are not known: e.g. by copying it out of one of
/// those, which Chatty's narrowed access list cannot stop.
pub fn foreign_handles(known: &HashSet<Holder>) -> Vec<String> {
    memory_handle_holders()
        .found
        .into_values()
        .filter(|found| !known.contains(&found.holder))
        .map(|Found { holder, name, .. }| format!("{name} (process {}) holds a handle that can read or change Chatty's memory", holder.pid))
        .collect()
}

/// The programs that could not be asked whether they hold one of Chatty's threads.
static THREADS_UNSEEN: Mutex<BTreeMap<u32, String>> = Mutex::new(BTreeMap::new());

/// The programs that got hold of one of Chatty's threads as the starter made it. Looked for once,
/// as the watch begins: later nobody gets one, as all threads are born closed, and the look takes
/// longer than the one above (every program has handles to threads of its own).
///
/// An error: that can't be told. Programs that can't be looked into are among those of [`not_inspected`].
pub fn foreign_thread_handles() -> Result<Vec<String>, String> {
    if crate::starter::closed_from_start() != Some(Ok(())) {
        return Ok(Vec::new()); // as with `holders`
    }
    let own = std::process::id();
    // SAFETY: a thread of ours, opened only to be asked, and closed by Owned.
    let mine = Owned(unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, GetCurrentThreadId()) });
    let table = handle_table().ok_or("Windows does not show which programs hold a handle to Chatty's threads")?;
    let Some(kind) = table.all().iter().find(|e| e.UniqueProcessId == own as usize && e.HandleValue == mine.0 as usize) else {
        return Err("Windows does not show Chatty's own handles".into());
    };
    let mut candidates: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for e in table.all() {
        if e.ObjectTypeIndex == kind.ObjectTypeIndex && e.UniqueProcessId != own as usize && e.GrantedAccess & THREAD_ACCESS != 0 {
            candidates.entry(e.UniqueProcessId as u32).or_default().push(e.HandleValue);
        }
    }
    let ours = |holder: HANDLE, value: usize| {
        let mut copy = null_mut();
        // SAFETY: the copy can only ask questions, and is closed by Owned.
        unsafe {
            DuplicateHandle(holder, value as HANDLE, GetCurrentProcess(), &mut copy, THREAD_QUERY_LIMITED_INFORMATION, 0, 0) != 0
                && GetProcessIdOfThread(Owned(copy).0) == own
        }
    };
    // SAFETY: a handle that is always valid, to this process.
    let own_user = User::of(unsafe { GetCurrentProcess() });
    let names = names_of(candidates.keys());
    let mut found = Vec::new();
    for (pid, handles) in candidates {
        // SAFETY: opened only to copy handles from it, and closed by Owned.
        let holder = Owned(unsafe { OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
        if !holder.is_open() {
            // Another user's is not looked into, as with the handles to its memory; one that ended needs no look.
            // SAFETY: opened only to ask whose it is, and closed by Owned.
            let holder = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
            let others = holder.is_open() && User::of(holder.0).is_some_and(|user| Some(user) != own_user);
            if let Some(name) = names.get(&pid).filter(|_| !others) {
                lock(&THREADS_UNSEEN).insert(pid, name.clone());
            }
            continue;
        }
        if handles.iter().any(|&value| ours(holder.0, value)) && !opens_everything(holder.0) {
            found.push(format!(
                "{} (process {pid}) holds a handle that can take over one of Chatty's threads",
                names.get(&pid).map_or("?", String::as_str)
            ));
        }
    }
    Ok(found)
}

/// What the look at other programs' handles did not cover, as a sentence without its full stop.
pub fn not_inspected() -> Option<String> {
    let holders = memory_handle_holders();
    if let Some(why) = holders.blind {
        return Some(format!("which programs hold a handle to Chatty could not be checked: {why}"));
    }
    let mut unseen = holders.unseen;
    unseen.extend(lock(&THREADS_UNSEEN).clone());
    unseen_programs(unseen.into_values().collect())
}

fn unseen_programs(mut names: Vec<String>) -> Option<String> {
    const SHOWN: usize = 5;
    let count = names.len();
    names.sort_by_key(|name| name.to_lowercase());
    names.dedup();
    let more = if names.len() > SHOWN { ", ..." } else { "" };
    names.truncate(SHOWN);
    let programs = if count == 1 { "1 program" } else { &format!("{count} programs") };
    // Programs choose their own names: none may write to the terminal.
    let names = crate::protocol::printable(&names.join(", "), 300);
    (count > 0).then(|| {
        format!("{programs} could not be looked into, as Windows, an administrator or the program itself forbids it: {names}{more}")
    })
}

#[cfg(test)]
mod tests;
