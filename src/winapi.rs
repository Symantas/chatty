// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The few Windows API functions Chatty's memory protection uses, declared by
//! hand (kernel32 and advapi32, which every Windows program links anyway).
#![allow(non_snake_case, clippy::upper_case_acronyms, dead_code)]

use std::ffi::c_void;

pub type HANDLE = isize;
pub type BOOL = i32;

pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
pub const MEM_RELEASE: u32 = 0x8000;
pub const PAGE_NOACCESS: u32 = 0x01;
pub const PAGE_READONLY: u32 = 0x02;
pub const PAGE_READWRITE: u32 = 0x04;

/// PROCESS_MITIGATION_POLICY values.
pub const PROCESS_DYNAMIC_CODE_POLICY: i32 = 2;
pub const PROCESS_EXTENSION_POINT_DISABLE_POLICY: i32 = 6;
pub const PROCESS_SIGNATURE_POLICY: i32 = 8;
pub const PROCESS_IMAGE_LOAD_POLICY: i32 = 10;

pub const SE_KERNEL_OBJECT: u32 = 6;
pub const DACL_SECURITY_INFORMATION: u32 = 0x4;
pub const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
pub const SDDL_REVISION_1: u32 = 1;

#[link(name = "kernel32")]
extern "system" {
    pub fn VirtualAlloc(address: *mut c_void, size: usize, allocation_type: u32, protect: u32) -> *mut c_void;
    pub fn VirtualProtect(address: *mut c_void, size: usize, new_protect: u32, old_protect: *mut u32) -> BOOL;
    pub fn VirtualLock(address: *mut c_void, size: usize) -> BOOL;
    pub fn VirtualUnlock(address: *mut c_void, size: usize) -> BOOL;
    pub fn VirtualFree(address: *mut c_void, size: usize, free_type: u32) -> BOOL;
    pub fn GetCurrentProcess() -> HANDLE;
    pub fn SetProcessMitigationPolicy(policy: i32, buffer: *const c_void, length: usize) -> BOOL;
    pub fn IsDebuggerPresent() -> BOOL;
    pub fn CheckRemoteDebuggerPresent(process: HANDLE, present: *mut BOOL) -> BOOL;
    pub fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    pub fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        length: *mut u32,
    ) -> BOOL;
    pub fn GetSecurityDescriptorDacl(descriptor: *mut c_void, present: *mut BOOL, dacl: *mut *mut c_void, defaulted: *mut BOOL) -> BOOL;
    pub fn SetSecurityInfo(
        handle: HANDLE,
        object_type: u32,
        information: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
}

#[link(name = "crypt32")]
extern "system" {
    pub fn CryptProtectMemory(data: *mut c_void, size: u32, flags: u32) -> BOOL;
    pub fn CryptUnprotectMemory(data: *mut c_void, size: u32, flags: u32) -> BOOL;
}

// --- crash reports ----------------------------------------------------------------

pub const SEM_FAILCRITICALERRORS: u32 = 0x1;
pub const SEM_NOGPFAULTERRORBOX: u32 = 0x2;
pub const WER_FAULT_REPORTING_FLAG_NOHEAP: u32 = 0x1;

// raw-dylib: not in every toolchain's import library.
#[link(name = "kernel32", kind = "raw-dylib")]
extern "system" {
    pub fn SetErrorMode(mode: u32) -> u32;
    pub fn WerSetFlags(flags: u32) -> i32;
}

// --- which devices there are (see `hardware`) ---------------------------------------

pub const CM_GETIDLIST_FILTER_ENUMERATOR: u32 = 0x1;
pub const CM_GETIDLIST_FILTER_PRESENT: u32 = 0x100;
pub const CM_GETIDLIST_FILTER_CLASS: u32 = 0x200;
pub const CR_SUCCESS: u32 = 0;
pub const CR_BUFFER_SMALL: u32 = 0x1A;

#[link(name = "cfgmgr32")]
extern "system" {
    pub fn CM_Get_Device_ID_List_SizeW(length: *mut u32, filter: *const u16, flags: u32) -> u32;
    pub fn CM_Get_Device_ID_ListW(filter: *const u16, buffer: *mut u16, length: u32, flags: u32) -> u32;
}

/// A NUL-terminated UTF-16 string.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

// --- what the tamper watchdog looks at -------------------------------------------------

pub const INVALID_HANDLE_VALUE: HANDLE = -1;
pub const TH32CS_SNAPPROCESS: u32 = 0x2;
pub const TH32CS_SNAPTHREAD: u32 = 0x4;
pub const TH32CS_SNAPMODULE: u32 = 0x8;
pub const PROCESS_VM_OPERATION: u32 = 0x8;
pub const PROCESS_VM_READ: u32 = 0x10;
pub const PROCESS_VM_WRITE: u32 = 0x20;
pub const PROCESS_CREATE_THREAD: u32 = 0x2;
pub const PROCESS_DUP_HANDLE: u32 = 0x40;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const THREAD_QUERY_INFORMATION: u32 = 0x0040;
pub const WRITE_DAC: u32 = 0x4_0000;
pub const DUPLICATE_SAME_ACCESS: u32 = 0x2;
pub const TOKEN_QUERY: u32 = 0x8;
pub const TOKEN_USER: i32 = 1;
pub const MEM_COMMIT_STATE: u32 = 0x1000;
pub const MEM_PRIVATE: u32 = 0x20000;
pub const MEM_MAPPED: u32 = 0x40000;
pub const MEM_IMAGE: u32 = 0x100_0000;
pub const PAGE_EXECUTE_ANY: u32 = 0x10 | 0x20 | 0x40 | 0x80;
pub const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
pub const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;
pub const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;

#[repr(C)]
pub struct PROCESSENTRY32W {
    pub dwSize: u32,
    pub cntUsage: u32,
    pub th32ProcessID: u32,
    pub th32DefaultHeapID: usize,
    pub th32ModuleID: u32,
    pub cntThreads: u32,
    pub th32ParentProcessID: u32,
    pub pcPriClassBase: i32,
    pub dwFlags: u32,
    pub szExeFile: [u16; 260],
}

#[repr(C)]
pub struct THREADENTRY32 {
    pub dwSize: u32,
    pub cntUsage: u32,
    pub th32ThreadID: u32,
    pub th32OwnerProcessID: u32,
    pub tpBasePri: i32,
    pub tpDeltaPri: i32,
    pub dwFlags: u32,
}

#[repr(C)]
pub struct MODULEENTRY32W {
    pub dwSize: u32,
    pub th32ModuleID: u32,
    pub th32ProcessID: u32,
    pub GlblcntUsage: u32,
    pub ProccntUsage: u32,
    pub modBaseAddr: *mut u8,
    pub modBaseSize: u32,
    pub hModule: *mut c_void,
    pub szModule: [u16; 256],
    pub szExePath: [u16; 260],
}

#[repr(C)]
pub struct MEMORY_BASIC_INFORMATION {
    pub BaseAddress: *mut c_void,
    pub AllocationBase: *mut c_void,
    pub AllocationProtect: u32,
    pub PartitionId: u16,
    pub RegionSize: usize,
    pub State: u32,
    pub Protect: u32,
    pub Type: u32,
}

/// SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HandleEntry {
    pub Object: *mut c_void,
    pub UniqueProcessId: usize,
    pub HandleValue: usize,
    pub GrantedAccess: u32,
    pub CreatorBackTraceIndex: u16,
    pub ObjectTypeIndex: u16,
    pub HandleAttributes: u32,
    pub Reserved: u32,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn GetCurrentProcessId() -> u32;
    pub fn OpenProcess(access: u32, inherit: BOOL, pid: u32) -> HANDLE;
    pub fn OpenThread(access: u32, inherit: BOOL, tid: u32) -> HANDLE;
    pub fn CloseHandle(handle: HANDLE) -> BOOL;
    pub fn DuplicateHandle(
        source_process: HANDLE,
        source: HANDLE,
        target_process: HANDLE,
        target: *mut HANDLE,
        access: u32,
        inherit: BOOL,
        options: u32,
    ) -> BOOL;
    pub fn GetProcessId(process: HANDLE) -> u32;
    pub fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> HANDLE;
    pub fn Process32FirstW(snapshot: HANDLE, entry: *mut PROCESSENTRY32W) -> BOOL;
    pub fn Process32NextW(snapshot: HANDLE, entry: *mut PROCESSENTRY32W) -> BOOL;
    pub fn Thread32First(snapshot: HANDLE, entry: *mut THREADENTRY32) -> BOOL;
    pub fn Thread32Next(snapshot: HANDLE, entry: *mut THREADENTRY32) -> BOOL;
    pub fn Module32FirstW(snapshot: HANDLE, entry: *mut MODULEENTRY32W) -> BOOL;
    pub fn Module32NextW(snapshot: HANDLE, entry: *mut MODULEENTRY32W) -> BOOL;
    pub fn VirtualQuery(address: *const c_void, info: *mut MEMORY_BASIC_INFORMATION, length: usize) -> usize;
    pub fn ReadProcessMemory(process: HANDLE, address: *const c_void, buffer: *mut c_void, size: usize, read: *mut usize) -> BOOL;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn OpenProcessToken(process: HANDLE, access: u32, token: *mut HANDLE) -> BOOL;
    pub fn GetTokenInformation(token: HANDLE, class: i32, info: *mut c_void, length: u32, returned: *mut u32) -> BOOL;
    pub fn SetKernelObjectSecurity(handle: HANDLE, information: u32, descriptor: *mut c_void) -> BOOL;
    pub fn EqualSid(a: *mut c_void, b: *mut c_void) -> BOOL;
}

#[link(name = "ntdll")]
extern "system" {
    pub fn NtQuerySystemInformation(class: u32, info: *mut c_void, length: u32, returned: *mut u32) -> i32;
    pub fn NtQueryInformationThread(thread: HANDLE, class: u32, info: *mut c_void, length: u32, returned: *mut u32) -> i32;
}

/// Text from a NUL-terminated UTF-16 buffer.
pub fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

/// A handle closed when dropped.
pub struct Owned(pub HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if self.0 != 0 && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: we own this handle and close it once.
            #[allow(unsafe_code)]
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}
