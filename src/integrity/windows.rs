// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the watchdog looks at on Windows.
#![allow(unsafe_code)]

use super::*;
use crate::winapi::*;
use std::collections::{BTreeMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::null_mut;
use std::sync::LazyLock;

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
        if !snapshot.is_open() {
            return out;
        }
        let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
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

/// Threads of ours that started outside every program file: those another
/// process created in Chatty (CreateRemoteThread into shellcode).
fn injected_threads() -> Vec<String> {
    let mut found = Vec::new();
    let own = std::process::id();
    // SAFETY: a thread snapshot walked with a correctly sized entry; each
    // thread opened only to ask where it started, then closed.
    unsafe {
        let snapshot = Owned(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
        if !snapshot.is_open() {
            return found;
        }
        let mut entry = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..Default::default() };
        let mut more = Thread32First(snapshot.0, &mut entry);
        while more != 0 {
            if entry.th32OwnerProcessID == own {
                let thread = Owned(OpenThread(THREAD_QUERY_INFORMATION, 0, entry.th32ThreadID));
                let mut start: usize = 0;
                if thread.is_open()
                    && NtQueryInformationThread(
                        thread.0,
                        ThreadQuerySetWin32StartAddress,
                        (&mut start as *mut usize).cast(),
                        size_of::<usize>() as u32,
                        null_mut(),
                    ) == 0
                    && start != 0
                {
                    let mut info = MEMORY_BASIC_INFORMATION::default();
                    if VirtualQuery(start as *const c_void, &mut info, size_of::<MEMORY_BASIC_INFORMATION>()) != 0 && info.Type != MEM_IMAGE
                    {
                        found.push(format!(
                            "thread {} started at {start:#x}, outside every program file (put there by another process?)",
                            entry.th32ThreadID
                        ));
                    }
                }
            }
            more = Thread32Next(snapshot.0, &mut entry);
        }
    }
    found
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
    let new: Vec<String> = modules().into_iter().filter(|path| !known.contains(path) && !asked.modules.contains(path)).collect();
    if new.is_empty() {
        return new;
    }
    let windows = windows_folder().map(|folder| folder.to_string_lossy().to_lowercase());
    let own = std::env::current_exe().ok().filter(|_| crate::lockdown::running_locked());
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

pub fn foreign_code(known: &HashSet<String>) -> Vec<String> {
    [executable_unbacked_memory(), injected_threads(), new_modules(known)].concat()
}

// --- handles to Chatty -----------------------------------------------------

/// Access that reads or changes a process's memory, or gets it some other way.
const MEMORY_ACCESS: u32 = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE;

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

/// Every open handle on the system.
fn handle_table() -> Option<Vec<HandleEntry>> {
    const EXTENDED_HANDLES: SYSTEM_INFORMATION_CLASS = 64; // SystemExtendedHandleInformation
    let mut size: usize = 4 << 20;
    loop {
        let mut buffer = vec![0u64; size / 8]; // 8-byte aligned
        let mut needed = 0u32;
        // SAFETY: the buffer is `size` bytes; the call writes at most that.
        let status = unsafe { NtQuerySystemInformation(EXTENDED_HANDLES, buffer.as_mut_ptr().cast(), size as u32, &mut needed) };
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
        let entries = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>().add(16).cast::<HandleEntry>(), count.min(room)) };
        return Some(entries.to_vec());
    }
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

/// What a look at the open handles found.
#[derive(Debug, Default)]
pub struct Holders {
    /// Processes of the same user, other than this one, holding a handle to
    /// this process with memory access, and their names.
    pub found: BTreeMap<u32, (Holder, String)>,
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
        let Some(mine) = table.iter().find(|e| e.UniqueProcessId == own as usize && e.HandleValue == me.0 as usize) else {
            return blind("Windows does not show Chatty's own handles");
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
                holders.found.insert(pid, (process, name));
            } else if answers.contains(&None) {
                holders.unseen.insert(pid, name);
            }
        }
    }
    holders
}

/// Who held such a handle when the watch began: the program that started
/// Chatty (from creating it), its console host. They are trusted, by process
/// id and start time, rather than the parent being singled out: these handles
/// were opened before Chatty narrowed its access list, every program
/// started gets them, and whoever held them then could already have
/// changed Chatty before the watch began. Only handles that appear later
/// count as interference.
pub fn holders() -> HashSet<Holder> {
    memory_handle_holders().found.into_values().map(|(holder, _)| holder).collect()
}

/// The processes that got such a handle since: e.g. by copying it out of one of
/// those, which Chatty's narrowed access list cannot stop.
pub fn foreign_handles(known: &HashSet<Holder>) -> Vec<String> {
    memory_handle_holders()
        .found
        .into_values()
        .filter(|(holder, _)| !known.contains(holder))
        .map(|(holder, name)| format!("{name} (process {}) holds a handle that can read or change Chatty's memory", holder.pid))
        .collect()
}

/// What the look at other programs' handles did not cover, as a sentence without its full stop.
pub fn not_inspected() -> Option<String> {
    let holders = memory_handle_holders();
    if let Some(why) = holders.blind {
        return Some(format!("which programs hold a handle to Chatty could not be checked: {why}"));
    }
    unseen_programs(holders.unseen.into_values().collect())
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
