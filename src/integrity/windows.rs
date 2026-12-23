// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the watchdog looks at on Windows.
#![allow(unsafe_code)]

use super::*;
use crate::winapi::*;
use std::collections::{BTreeMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::null_mut;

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

/// DLLs loaded since the watch began from outside Windows' own folder and
/// Chatty's: injected ones. (Windows loads its own DLLs late, from there.)
fn new_modules(known: &HashSet<String>) -> Vec<String> {
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase() + "\\";
    let own_dir = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.to_string_lossy().to_lowercase() + "\\"));
    modules()
        .into_iter()
        .filter(|path| !known.contains(path) && !path.starts_with(&system) && !own_dir.as_ref().is_some_and(|d| path.starts_with(d)))
        .map(|path| format!("a DLL loaded from {path}, outside Windows' own folder"))
        .collect()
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
        let (Some(table), Some(own_user)) = (handle_table(), User::of(GetCurrentProcess())) else { return found };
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
            if !holder.is_open() {
                holder = Owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid));
            }
            if !holder.is_open() || User::of(holder.0).as_ref() != Some(&own_user) {
                continue;
            }
            let holds_ours = by_address
                || handles.iter().any(|&value| {
                    let mut copy = null_mut();
                    DuplicateHandle(holder.0, value as HANDLE, GetCurrentProcess(), &mut copy, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0) != 0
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

/// The processes that got such a handle since: e.g. by copying it out of one of
/// those, which Chatty's narrowed access list cannot stop.
pub fn foreign_handles(known: &HashSet<u32>) -> Vec<String> {
    memory_handle_holders()
        .into_iter()
        .filter(|(pid, _)| !known.contains(pid))
        .map(|(pid, name)| format!("{name} (process {pid}) holds a handle that can read or change Chatty's memory"))
        .collect()
}
