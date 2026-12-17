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

/// A NUL-terminated UTF-16 string.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
