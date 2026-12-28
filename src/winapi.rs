// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The Windows functions that Chatty's memory protection and its watchdog
//! call, as Microsoft itself describes them (windows-sys), and what makes
//! calling them easier.
#![allow(unsafe_code)]

use std::iter::once;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

pub(crate) use windows_sys::Wdk::System::SystemInformation::{
    NtQuerySystemInformation, SystemCodeIntegrityInformation, SYSTEM_INFORMATION_CLASS,
};
pub(crate) use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Device_ID_ListW, CM_Get_Device_ID_List_SizeW, CM_GETIDLIST_FILTER_CLASS, CM_GETIDLIST_FILTER_ENUMERATOR,
    CM_GETIDLIST_FILTER_PRESENT, CR_BUFFER_SMALL, CR_SUCCESS,
};
pub(crate) use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE, FILETIME, HANDLE,
    INVALID_HANDLE_VALUE, STATUS_INFO_LENGTH_MISMATCH,
};
pub(crate) use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
pub(crate) use windows_sys::Win32::Security::Cryptography::{CryptProtectMemory, CryptUnprotectMemory};
pub(crate) use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, EqualSid, GetSecurityDescriptorDacl, GetTokenInformation, LookupPrivilegeValueW,
    PrivilegeCheck, SecurityImpersonation, SetKernelObjectSecurity, SetTokenInformation, TokenDefaultDacl, TokenImpersonation,
    TokenPrimary, TokenUser, DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, PRIVILEGE_SET, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SE_DEBUG_NAME, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES, TOKEN_ALL_ACCESS,
    TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY, TOKEN_USER,
};
pub(crate) use windows_sys::Win32::Storage::FileSystem::{WRITE_DAC, WRITE_OWNER};
pub(crate) use windows_sys::Win32::System::Console::{FlushConsoleInputBuffer, GetStdHandle, SetConsoleCtrlHandler, STD_INPUT_HANDLE};
pub(crate) use windows_sys::Win32::System::Diagnostics::Debug::{
    CheckRemoteDebuggerPresent, IsDebuggerPresent, ReadProcessMemory, SetErrorMode, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE,
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
};
pub(crate) use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW, Thread32First, Thread32Next, MODULEENTRY32W,
    PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
};
pub(crate) use windows_sys::Win32::System::ErrorReporting::{WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP};
pub(crate) use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualLock, VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED,
    MEM_PRIVATE, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS,
    PAGE_READONLY, PAGE_READWRITE,
};
pub(crate) use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetSystemWindowsDirectoryW};
pub(crate) use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThreadId, GetProcessId, GetProcessIdOfThread, GetProcessMitigationPolicy, GetProcessTimes, OpenProcess,
    OpenProcessToken, OpenThread, ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
    ProcessSignaturePolicy, SetProcessMitigationPolicy, SetThreadToken, TerminateProcess, PROCESS_CREATE_PROCESS, PROCESS_CREATE_THREAD,
    PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
    THREAD_DIRECT_IMPERSONATION, THREAD_GET_CONTEXT, THREAD_QUERY_LIMITED_INFORMATION, THREAD_SET_CONTEXT, THREAD_SET_THREAD_TOKEN,
};

/// A NUL-terminated UTF-16 string.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(once(0)).collect()
}

/// Text from a NUL-terminated UTF-16 buffer.
pub fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

/// A folder that Windows itself names, by one of its functions for that. Never
/// asked of %SystemRoot%, which whoever starts Chatty can set.
fn folder(ask: unsafe extern "system" fn(*mut u16, u32) -> u32) -> Option<PathBuf> {
    let mut buffer = [0u16; 260];
    // SAFETY: both functions passed in below write at most as many characters as the buffer is said to have.
    let length = unsafe { ask(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    (length != 0 && length < buffer.len()).then(|| PathBuf::from(from_wide(&buffer)))
}

/// Windows' folder of its own programs, `C:\Windows\System32`.
pub fn system32() -> Option<PathBuf> {
    folder(GetSystemDirectoryW)
}

/// Windows' own folder, `C:\Windows`.
pub fn windows_folder() -> Option<PathBuf> {
    folder(GetSystemWindowsDirectoryW)
}

/// A handle closed when dropped.
pub struct Owned(pub HANDLE);

impl Owned {
    /// Whether Windows gave a handle at all: some of its functions answer 0
    /// when they fail, others INVALID_HANDLE_VALUE.
    pub fn is_open(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }

    /// The handle, for something else that closes it.
    pub fn into_raw(self) -> HANDLE {
        let handle = self.0;
        std::mem::forget(self);
        handle
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if self.is_open() {
            // SAFETY: we own this handle and close it once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// The user that a process runs as.
pub struct User(Vec<u64>);

impl User {
    /// None if Windows does not say.
    pub fn of(process: HANDLE) -> Option<User> {
        let mut token = null_mut();
        // SAFETY: `token` receives a handle that only answers questions; Owned closes it.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let token = Owned(token);
        let mut buffer = vec![0u64; 64]; // a TOKEN_USER with the longest SID there is takes 84 bytes
        let (size, mut used) = (size_of_val(&buffer[..]) as u32, 0);
        // SAFETY: the call writes at most `size` bytes, the length of the buffer.
        let answered = unsafe { GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr().cast(), size, &mut used) } != 0;
        answered.then_some(User(buffer))
    }

    /// Who runs this process.
    pub fn of_current() -> Option<User> {
        // SAFETY: a handle that is always valid, to this process.
        User::of(unsafe { GetCurrentProcess() })
    }

    /// As Windows writes it in access lists: `S-1-5-21-...`.
    pub fn name(&self) -> Option<String> {
        let mut text = null_mut();
        // SAFETY: our own valid SID in; a LocalAlloc'd text out that ends with a zero, read up to that and freed.
        unsafe {
            if ConvertSidToStringSidW(self.sid(), &mut text) == 0 {
                return None;
            }
            let length = (0..).take_while(|&at| *text.add(at) != 0).count();
            let name = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
            LocalFree(text.cast());
            Some(name)
        }
    }

    /// Points into this User: valid as long as it is.
    pub fn sid(&self) -> PSID {
        // SAFETY: `of` had the buffer, aligned for it, filled with a TOKEN_USER.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
}

/// Whether the program that `process` opens gets past every access list: it has turned on the right to debug
/// all programs, which only an administrator's can. No, if Windows does not say.
pub fn opens_everything(process: HANDLE) -> bool {
    let (mut token, mut right, mut on) = (null_mut(), LUID_AND_ATTRIBUTES::default(), 0);
    // SAFETY: its token, opened for query and closed by Owned; the rest is written to structures of our own.
    unsafe {
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let token = Owned(token);
        if LookupPrivilegeValueW(null(), SE_DEBUG_NAME, &mut right.Luid) == 0 {
            return false;
        }
        let mut asked = PRIVILEGE_SET { PrivilegeCount: 1, Control: 0, Privilege: [right] };
        PrivilegeCheck(token.0, &mut asked, &mut on) != 0 && on != 0
    }
}

impl PartialEq for User {
    fn eq(&self, other: &User) -> bool {
        // SAFETY: both point at SIDs in their own live buffers.
        unsafe { EqualSid(self.sid(), other.sid()) != 0 }
    }
}
