// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The limits of Chatty's processes on Windows.
//!
//! # The workers: `Network`, `Files` and `Window`
//!
//! The launcher creates each of them in a container of Windows' own (an AppContainer) that is allowed nothing:
//! it opens no file or key of yours, no connection, not even to this computer, and none of your other programs.
//! (A token with fewer rights would do for files, but it doesn't stop connections, and a system that is given
//! one that weak refuses it the pipes it needs.) On top of that:
//!
//! * A job, which ends the worker when the launcher ends, however that happens, and allows it no second process.
//!   Windows refuses it child processes by a rule of the process, too.
//! * The part of Windows' kernel that draws windows (win32k), in which many holes were found, is closed to it. (Not to
//!   `Window`, which is there to draw one. So what it hears from the key holder is only shapes and texts, and nobody else speaks to it
//!   but the launcher.)
//! * All the rules that Chatty itself has from its first instruction, and the same closed access lists.
//!
//! So a worker can use only what the launcher hands it: its links, and what is passed to it later
//! ([`Worker::give`], or by the key holder, which has a handle for that). That is why the launcher keeps the network's sockets and copies what they carry to
//! pipes ([`relay`]). Windows' way of passing on a socket has to open the worker by its number, and no
//! program can do that, Chatty's launcher included. The same goes for files: the launcher opens the one that
//! you send, and makes the one that is saved.
//!
//! Windows makes no process in a container that it doesn't know, so the first worker of each kind has it make one:
//! a few entries in your part of the registry, and a folder in `%LOCALAPPDATA%\Packages`. That folder is the only
//! place a worker could write to by itself. Chatty puts nothing in it and reads nothing from it, and an erase takes it away
//! ([`forget`]).
//!
//! # The key holder
//!
//! With a window of Chatty's own, win32k is closed to it too, before it has a name, a passphrase or a key ([`close_win32k`]). In a
//! terminal it is not: which letter a key with Ctrl stands for on your keyboard, only that part of Windows can tell.
//! A program that it starts would have the same limit, and Tor and PowerShell end at once with it. So with a window the launcher
//! starts what the first run needs, too.
//!
//! It puts itself into a job that allows no second process, once the chat begins. (It keeps your rights, so it could
//! still have Windows, or another program of yours, start one. The job doesn't see that.) The launcher starts Tor, erases, and
//! reads the clipboard, which takes a program. What this one can do itself, it does, so that nobody else sees it: it
//! asks the keyring, puts text on the clipboard (with a window, that one does), and looks at your other programs and who has a
//! handle to it.
//! It keeps its access to your files, which the key store and the keyring need, and Windows has no way of giving
//! up connections alone. So that it opens none is up to its code.
//!
//! # The launcher
//!
//! It starts programs and opens connections and files, so it only keeps to the rules that all of them have.
#![allow(unsafe_code)]

use super::{Allowed, Part};
use crate::hardening::windows as closed;
use crate::winapi::*;
use std::ffi::c_void;
use std::io::{self, Error};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};
use tokio::net::TcpStream;
use windows_sys::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_PATH_NOT_FOUND,
    GENERIC_READ, GENERIC_WRITE, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, GRANT_ACCESS, SE_FILE_OBJECT, TRUSTEE_IS_SID,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{FreeSid, TokenCapabilities, TokenIsAppContainer, SECURITY_CAPABILITIES, TOKEN_INFORMATION_CLASS};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Threading::*;

/// What Windows is to refuse in every process of Chatty from its first instruction on: hooks, code made at
/// run time, jumps to where no function begins, and DLLs from the network, from files of low integrity, or
/// from elsewhere when System32 has them. (Not yet "only Microsoft's DLLs": it could count chatty.exe
/// among them. `hardening` turns that on.)
pub(crate) const RULES: u64 = 1 << 32 // PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON, ..
    | 1 << 36 // PROHIBIT_DYNAMIC_CODE
    | 1 << 40 // CONTROL_FLOW_GUARD
    | 1 << 52 // IMAGE_LOAD_NO_REMOTE
    | 1 << 56 // IMAGE_LOAD_NO_LOW_LABEL
    | 1 << 60; // IMAGE_LOAD_PREFER_SYSTEM32

/// Tells a worker which part it is, and the numbers of its links. Whoever sets it only gets a Chatty that
/// refuses to go on: [`enter`] asks Windows for the limits.
const PART: &str = "CHATTY_PART";

/// How much a pipe holds before its writer waits.
const PIPE_SIZE: u32 = 1 << 16;

fn failed(what: &str) -> String {
    format!("{what}: {}", Error::last_os_error())
}

// --- limits that a process sets or finds on itself ---------------------------

/// Limit this process for good, or make sure that it was created so. Err: the part must not go on.
/// (Which folders are allowed makes no difference here: a worker opens none, the others are not kept from any.)
pub fn enter(part: Part, _allowed: &Allowed) -> Result<(), String> {
    closed::keep_rules()?;
    match part {
        Part::Launcher => Ok(()),
        Part::KeyHolder => {
            // (with a window it was closed before there was anything to keep)
            if crate::parts::has_window() {
                win32k_is_closed()?;
            }
            no_more_processes()
        }
        Part::Window => is_contained(),
        Part::Network | Part::Files => {
            close_win32k()?;
            is_contained()
        }
    }
}

/// What Windows can't do.
pub(super) const NOT_ALL: &str =
    "for the part with your keys only partly: it can't start a program by itself, but Windows can't keep it from files and \
     connections, nor from having another program of yours start one. The parts that speak to the internet, handle files and draw \
     the window can do none of that";

/// Nor what it does in a terminal.
const DRAWS: &str = "With --terminal, it also needs the part of Windows that draws windows, to know your keyboard";

/// How far the parts are limited, for the key holder to say. The others looked themselves, before they went on ([`enter`]),
/// and nothing takes these limits away again.
pub(super) fn state() -> super::State {
    match only_process() {
        Ok(()) if win32k_is_closed().is_ok() => super::State::Partly(NOT_ALL.into()),
        Ok(()) => super::State::Partly(format!("{NOT_ALL}. {DRAWS}")),
        Err(why) => super::State::Open(format!("{} may start programs: {why}", Part::KeyHolder)),
    }
}

/// From now on this process can't start another.
fn no_more_processes() -> Result<(), String> {
    let job = new_job(JOB_OBJECT_LIMIT_ACTIVE_PROCESS)?;
    // SAFETY: a handle that is always valid, to this process. The job stays when our handle to it is closed:
    // it lasts as long as a process is in it, and then nobody can open it to change it.
    if unsafe { AssignProcessToJobObject(job.0, GetCurrentProcess()) } == 0 {
        return Err(failed("putting it into a job"));
    }
    only_process()
}

/// Whether the job that this process is in allows no other, by what Windows says.
fn only_process() -> Result<(), String> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    let size = size_of_val(&limits) as u32;
    // SAFETY: null means our own job (of several, the innermost); the answer goes to a structure of ours.
    let asked =
        unsafe { QueryInformationJobObject(null_mut(), JobObjectExtendedLimitInformation, (&raw mut limits).cast(), size, null_mut()) };
    if asked == 0 {
        return Err(failed("its job"));
    }
    let basic = limits.BasicLimitInformation;
    match basic.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS != 0 && basic.ActiveProcessLimit == 1 {
        true => Ok(()),
        false => Err("its job lets it start programs".into()),
    }
}

/// No more calls to the part of the kernel that draws windows. Not when the worker is created: then a DLL that
/// needs it would end the process without a word. Nothing has reached the worker from outside yet.
pub(crate) fn close_win32k() -> Result<(), String> {
    let on = 1u32; // DisallowWin32kSystemCalls
                   // SAFETY: the policy is a single DWORD of flags, passed by pointer with its size.
    if unsafe { SetProcessMitigationPolicy(ProcessSystemCallDisablePolicy, (&raw const on).cast(), 4) } == 0 {
        return Err(failed("closing win32k (did a DLL load that needs it, as user32.dll?)"));
    }
    win32k_is_closed()
}

fn win32k_is_closed() -> Result<(), String> {
    let mut set = 0u32;
    // SAFETY: the policy is a single DWORD of flags, written by pointer with its size.
    if unsafe { GetProcessMitigationPolicy(GetCurrentProcess(), ProcessSystemCallDisablePolicy, (&raw mut set).cast(), 4) } == 0 {
        return Err(failed("asking whether win32k is closed"));
    }
    (set & 1 != 0).then_some(()).ok_or_else(|| "win32k is still open to it".into())
}

/// Whether Windows made this process with the limits of a worker.
fn is_contained() -> Result<(), String> {
    if ask_token(TokenIsAppContainer, "whether it is in a container")? == 0 {
        return Err("it is in no container".into());
    }
    if ask_token(TokenCapabilities, "what its container may do")? != 0 {
        return Err("its container is allowed something".into());
    }
    let mut set = 0u32;
    // SAFETY: the policy is a single DWORD of flags, written by pointer with its size.
    if unsafe { GetProcessMitigationPolicy(GetCurrentProcess(), ProcessChildProcessPolicy, (&raw mut set).cast(), 4) } == 0 {
        return Err(failed("asking whether it may start programs"));
    }
    if set & 1 == 0 {
        return Err("it may start programs".into()); // NoChildProcessCreation
    }
    only_process()
}

/// The first number of what Windows knows about our token: a yes or no, or how many follow.
fn ask_token(what: TOKEN_INFORMATION_CLASS, name: &str) -> Result<u32, String> {
    // What GetCurrentProcessToken() gives: good for asking, even where the token is closed to its own process.
    let token = -4isize as HANDLE;
    let (mut buffer, mut used) = ([0u64; 128], 0);
    // SAFETY: at most as many bytes as the buffer has are written to it; it is aligned for any of the answers.
    let answered = unsafe { GetTokenInformation(token, what, buffer.as_mut_ptr().cast(), size_of_val(&buffer) as u32, &mut used) };
    if answered == 0 {
        return Err(failed(&format!("asking {name}")));
    }
    // (both kinds of answer begin with 32 bits, and Windows runs only on processors that store the low ones first)
    Ok(buffer[0] as u32)
}

/// A new job with these limits, for one process.
fn new_job(limits: JOB_OBJECT_LIMIT) -> Result<Owned, String> {
    // SAFETY: a job without a name, which Owned closes.
    let job = Owned(unsafe { CreateJobObjectW(null(), null()) });
    if !job.is_open() {
        return Err(failed("a job"));
    }
    limit(&job, limits)?;
    Ok(job)
}

/// From now on the job has these limits, and no others.
fn limit(job: &Owned, limits: JOB_OBJECT_LIMIT) -> Result<(), String> {
    let mut set = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    set.BasicLimitInformation.LimitFlags = limits;
    set.BasicLimitInformation.ActiveProcessLimit = 1;
    // SAFETY: a job of ours, and a structure of our own with its size.
    match unsafe { SetInformationJobObject(job.0, JobObjectExtendedLimitInformation, (&raw const set).cast(), size_of_val(&set) as u32) } {
        0 => Err(failed("the limits of a job")),
        _ => Ok(()),
    }
}

/// The job of a process that is to outlive this one, or to end by itself, until it runs. A halted process can't end by itself: if we end
/// before we let it run, however that happens, Windows ends it. What it starts is not in the job.
pub(crate) struct UntilItRuns(Owned);

impl UntilItRuns {
    pub fn new() -> Result<UntilItRuns, String> {
        new_job(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK).map(UntilItRuns)
    }

    pub fn handle(&self) -> HANDLE {
        self.0 .0
    }

    /// It runs: from now on it is on its own. On an error Windows ends it.
    pub fn it_runs(self) -> Result<(), String> {
        limit(&self.0, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)
    }
}

// --- creating processes ------------------------------------------------------

/// Only one Chatty of this session has a container made at a time: Windows refuses some of those that ask at once, and
/// undoes for one what it has just made for another.
struct Turn(Owned);

/// Another program could keep the turn for itself. Then it goes on without, as if nobody else asked.
const TURN_WITHIN_MS: u32 = 5000;

impl Turn {
    fn wait() -> Option<Turn> {
        // SAFETY: no attributes and a name that ends with a zero; what comes out is checked, and closed by `Owned`.
        let turn = Owned(unsafe { CreateMutexW(null(), 0, wide("Local\\chatty.makes-a-container").as_ptr()) });
        if !turn.is_open() {
            return None;
        }
        // SAFETY: open. (One that ended while it had the turn leaves it to the next.)
        let got = unsafe { WaitForSingleObject(turn.0, TURN_WITHIN_MS) };
        [WAIT_OBJECT_0, WAIT_ABANDONED].contains(&got).then(|| Turn(turn))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        // SAFETY: open, and this thread has the turn: a `Turn` never leaves the function that waited for it.
        unsafe { ReleaseMutex(self.0 .0) };
    }
}

/// A container that is allowed nothing, one for each part.
pub(crate) struct Container {
    name: String,
    sid: PSID,
}

/// As Windows writes the error `code` where it gives an HRESULT.
const fn hresult(code: u32) -> i32 {
    (0x8007_0000 | code) as i32
}

impl Container {
    fn of(part: Part) -> Result<Container, String> {
        Container::named(&format!("chatty.{}", name_of(part)?))
    }

    fn named(name: &str) -> Result<Container, String> {
        let mut sid = null_mut();
        // SAFETY: a name that ends with a zero in, a SID out, which `drop` frees.
        let result = unsafe { DeriveAppContainerSidFromAppContainerName(wide(name).as_ptr(), &mut sid) };
        if result < 0 || sid.is_null() {
            return Err(format!("a container: {}", Error::from_raw_os_error(result)));
        }
        Ok(Container { name: name.to_owned(), sid })
    }

    /// Have Windows make it, for you alone. Fine if it is there.
    fn make(&self) -> Result<(), String> {
        let _turn = Turn::wait();
        let (name, about, mut sid) = (wide(&self.name), wide("A part of Chatty that may do nothing by itself"), null_mut());
        // SAFETY: texts that end with a zero, no capabilities; the SID that comes out is freed once (null does no harm).
        let make = || unsafe {
            let result = CreateAppContainerProfile(name.as_ptr(), name.as_ptr(), about.as_ptr(), null(), 0, &mut sid);
            if !sid.is_null() {
                FreeSid(sid);
            }
            result
        };
        // (What Windows makes for it on the way must not get the access list that closes our new threads.)
        let result = closed::while_starting(make).map_err(|e| e.to_string())?;
        if result < 0 && result != hresult(ERROR_ALREADY_EXISTS) {
            return Err(format!("having Windows make its container: {}", Error::from_raw_os_error(result)));
        }
        Ok(())
    }

    /// Take it away, with its folder. Fine if it is not there.
    fn delete(&self) -> Result<(), String> {
        // SAFETY: a name that ends with a zero.
        let delete = || unsafe { DeleteAppContainerProfile(wide(&self.name).as_ptr()) };
        let result = closed::while_starting(delete).map_err(|e| e.to_string())?;
        if result < 0 && ![ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_NOT_FOUND].map(hresult).contains(&result) {
            return Err(format!("the container {}: {}", self.name, Error::from_raw_os_error(result)));
        }
        Ok(())
    }

    /// Let it read `program`, which it has to run. In a folder of yours Windows doesn't let any container do that.
    /// (Chatty's program is no secret, and nothing else in its folder is opened.)
    fn may_run(&self, program: &[u16]) -> Result<(), String> {
        let (mut old, mut new, mut descriptor) = (null_mut(), null_mut(), null_mut());
        let mut entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            grfAccessMode: GRANT_ACCESS,
            ..Default::default()
        };
        entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entry.Trustee.ptstrName = self.sid.cast();
        let list = DACL_SECURITY_INFORMATION;
        // SAFETY: a path that ends with a zero. `old` points into `descriptor`; that and `new` are freed once,
        // after their last use. The SID in `entry` lives as long as this container.
        let code = unsafe {
            let path = program.as_ptr();
            let mut code = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, list, null_mut(), null_mut(), &mut old, null_mut(), &mut descriptor);
            if code == 0 {
                code = SetEntriesInAclW(1, &entry, old, &mut new);
            }
            if code == 0 {
                code = SetNamedSecurityInfoW(path, SE_FILE_OBJECT, list, null_mut(), null_mut(), new, null());
            }
            LocalFree(new.cast());
            LocalFree(descriptor);
            code
        };
        match code {
            0 => Ok(()),
            code => Err(format!("letting it read its own program: {}", Error::from_raw_os_error(code as i32))),
        }
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        // SAFETY: ours, and freed once.
        unsafe { FreeSid(self.sid) };
    }
}

/// Take away what Windows keeps of the workers' containers. For an erase: the next chat has them made anew.
pub fn forget() -> Result<(), String> {
    WORKERS.into_iter().try_for_each(|part| Container::of(part)?.delete())
}

const WORKERS: [Part; 3] = [Part::Network, Part::Files, Part::Window];

/// What a list of programs shows of it, too.
pub(crate) fn name_of(part: Part) -> Result<&'static str, String> {
    match part {
        Part::Network => Ok("network"),
        Part::Files => Ok("files"),
        Part::Window => Ok("window"),
        Part::Launcher | Part::KeyHolder => Err(format!("{part:?} is no worker")),
    }
}

/// A copy of `handle` that a new process can get. Not open if there is none.
pub(crate) fn inheritable(handle: HANDLE) -> Owned {
    let mut copy = null_mut();
    if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
        // SAFETY: a copy of a handle of our own.
        unsafe { DuplicateHandle(GetCurrentProcess(), handle, GetCurrentProcess(), &mut copy, 0, 1, DUPLICATE_SAME_ACCESS) };
    }
    Owned(copy)
}

/// A process of Chatty's that is to be made.
pub(crate) struct New<'a> {
    pub program: &'a Path,
    /// Its command line, which ends with a zero.
    pub line: Vec<u16>,
    /// What it reads from and writes to, or null.
    pub standard: [HANDLE; 3],
    /// All that it gets of our handles.
    pub handles: &'a [HANDLE],
    /// Its job. It is made in that, so that it can't be left behind, halted, if we end before we could put it there or let it run.
    pub job: HANDLE,
    /// For a worker: its container, and its environment (`NAME=value`, each ending with a zero, then one more).
    pub worker: Option<(&'a Container, Vec<u16>)>,
}

impl New<'_> {
    /// Make it, closed, and halted before its first instruction: the process and its thread.
    /// An error comes with its number, if it is Windows'.
    pub fn create(&self, rules: Option<u64>) -> Result<(Owned, Owned), (String, Option<u32>)> {
        let failed = |what: &str| {
            let error = Error::last_os_error();
            (format!("{what}: {error}"), error.raw_os_error().map(|code| code as u32))
        };
        let program: Vec<u16> = self.program.as_os_str().encode_wide().chain([0]).collect();
        let mut line = self.line.clone(); // Windows may change it
        let lists = (closed::AccessList::new(closed::PROCESS_SDDL), closed::AccessList::new(closed::THREAD_SDDL));
        let (Some(for_process), Some(for_thread)) = lists else { return Err(failed("an access list")) };
        let mut info = STARTUPINFOEXW::default();
        info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        [info.StartupInfo.hStdInput, info.StartupInfo.hStdOutput, info.StartupInfo.hStdError] = self.standard;
        let mut flags = CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT;
        if !crate::console::here() {
            flags |= DETACHED_PROCESS; // or an older Windows would open one for it
        }
        let (mut environment, mut folder) = (null(), None);
        let container = self.worker.as_ref().map(|(container, block)| {
            flags |= CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS; // no console: that would be a way to you
            environment = block.as_ptr().cast::<c_void>();
            folder = system32().map(|folder| folder.as_os_str().encode_wide().chain([0]).collect::<Vec<u16>>()); // one that it can open
            SECURITY_CAPABILITIES { AppContainerSid: container.sid, Capabilities: null_mut(), CapabilityCount: 0, Reserved: 0 }
        });
        let token = self.worker.as_ref().map(|_| closed::copy_of_token()).transpose().map_err(|why| (why, None))?;
        let no_children = 1u32; // PROCESS_CREATION_CHILD_PROCESS_RESTRICTED
        let mut made = PROCESS_INFORMATION::default();
        let mut size = 0;
        const ATTRIBUTES: u32 = 5;
        // SAFETY: the list of attributes gets the room it asks for, aligned for pointers. What it points to
        // (`handles`, `rules`, `container`, `no_children`, `self.job`) and everything else lives until the process is made.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), ATTRIBUTES, 0, &mut size); // says how much room
            let mut room = vec![0usize; size.div_ceil(size_of::<usize>())];
            info.lpAttributeList = room.as_mut_ptr().cast();
            if InitializeProcThreadAttributeList(info.lpAttributeList, ATTRIBUTES, 0, &mut size) == 0 {
                return Err(failed("its attributes"));
            }
            let set = |what: u32, value: *const c_void, size: usize| {
                UpdateProcThreadAttribute(info.lpAttributeList, 0, what as usize, value, size, null_mut(), null()) != 0
            };
            let ready = set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, self.handles.as_ptr().cast(), size_of_val(self.handles))
                && rules.as_ref().is_none_or(|rules| set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, (&raw const *rules).cast(), 8))
                && container.as_ref().is_none_or(|container| {
                    let size = size_of::<SECURITY_CAPABILITIES>();
                    set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, (&raw const *container).cast(), size)
                        && set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, (&raw const no_children).cast(), 4)
                })
                && set(PROC_THREAD_ATTRIBUTE_JOB_LIST, (&raw const self.job).cast(), size_of::<HANDLE>());
            let (program, line, start) = (program.as_ptr(), line.as_mut_ptr(), (&raw const info).cast());
            let (for_process, for_thread) = (&for_process.attributes(), &for_thread.attributes());
            let folder = folder.as_ref().map_or(null(), |folder| folder.as_ptr());
            let created = ready
                && match &token {
                    None => CreateProcessW(program, line, for_process, for_thread, 1, flags, environment, folder, start, &mut made),
                    Some(Owned(token)) => CreateProcessAsUserW(
                        *token,
                        program,
                        line,
                        for_process,
                        for_thread,
                        1,
                        flags,
                        environment,
                        folder,
                        start,
                        &mut made,
                    ),
                } != 0;
            let why = failed(if ready { "creating it" } else { "its attributes" }); // before anything else fails
            DeleteProcThreadAttributeList(info.lpAttributeList);
            created.then(|| (Owned(made.hProcess), Owned(made.hThread))).ok_or(why)
        }
    }
}

// --- the launcher's side of a worker -----------------------------------------

/// A handle to a worker that can do everything.
pub(crate) struct Process(Owned);

/// A worker, as the launcher holds it. It ends when this is dropped.
pub struct Worker {
    process: Process,
    /// Its only handle: Windows ends the worker when it is closed.
    _job: Owned,
}

// SAFETY: handles belong to the whole process, and what we do with these may be done by any thread at any time.
unsafe impl Send for Worker {}
// SAFETY: as above.
unsafe impl Sync for Worker {}
// SAFETY: as above.
unsafe impl Send for Process {}

impl Process {
    pub fn handle(&self) -> HANDLE {
        self.0 .0
    }

    pub fn ended(&self) -> Option<u32> {
        let mut code = 0;
        // SAFETY: our own handle, which may wait and ask.
        unsafe { (WaitForSingleObject(self.0 .0, 0) == WAIT_OBJECT_0 && GetExitCodeProcess(self.0 .0, &mut code) != 0).then_some(code) }
    }

    pub fn end(&self, code: u32) {
        // SAFETY: our own handle to a process that we made.
        unsafe { TerminateProcess(self.0 .0, code) };
    }
}

/// Start Chatty again as this part, contained, and give it `links`. `arguments` only tell you, in a list of
/// programs, which part it is. It then finds out by [`asked`], and has to call [`enter`].
pub fn start(part: Part, arguments: &[&str], links: Vec<Owned>) -> Result<Worker, String> {
    start_in(&Container::of(part)?, part, arguments, links, &[])
}

fn start_in(
    container: &Container,
    part: Part,
    arguments: &[&str],
    links: Vec<Owned>,
    variables: &[(&str, &str)],
) -> Result<Worker, String> {
    let program = std::env::current_exe().map_err(|e| format!("its program: {e}"))?;
    let given: Vec<Owned> = links.iter().map(|link| inheritable(link.0)).collect();
    if !given.iter().all(Owned::is_open) {
        return Err(failed("its links"));
    }
    drop(links); // so that the other ends hear when the worker has ended
    let handles: Vec<HANDLE> = given.iter().map(|link| link.0).collect();
    let numbers: String = handles.iter().map(|&link| format!(" {}", link as usize)).collect();
    let windows = windows_folder().ok_or("Windows does not say where it is")?;
    let data = std::env::var("LOCALAPPDATA").map_err(|_| "LOCALAPPDATA, which Windows needs for a container, is not set")?;
    // Nothing else of our own environment, which can tell a lot about you. In the order of the names, as Windows wants it.
    let mut environment = vec![
        ("LOCALAPPDATA".to_owned(), data), // Windows puts the container's own folder in its place
        (PART.to_owned(), format!("{}{numbers}", name_of(part)?)),
        ("SystemRoot".to_owned(), windows.to_string_lossy().into_owned()),
    ];
    environment.extend(variables.iter().map(|&(name, value)| (name.to_owned(), value.to_owned())));
    environment.sort_by_key(|(name, _)| name.to_uppercase());
    let block: String = environment.iter().map(|(name, value)| format!("{name}={value}\0")).collect();
    // (none of our own arguments has a space or a quote in it)
    let line = wide(&["chatty"].iter().chain(arguments).copied().collect::<Vec<_>>().join(" "));
    let limits = JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    let job = new_job(limits)?;
    let worker = Some((container, wide(&block)));
    let new = New { program: &program, line, standard: [null_mut(); 3], handles: &handles, job: job.0, worker };
    let mut tries = 0;
    let mut not_made = String::new();
    let (process, thread) = loop {
        let (why, code) = match closed::while_starting(|| new.create(Some(RULES))).map_err(|e| e.to_string())? {
            Ok(made) => break made,
            Err(why) => why,
        };
        tries += 1;
        match code {
            Some(ERROR_ACCESS_DENIED) if tries <= 8 => {
                let path: Vec<u16> = program.as_os_str().encode_wide().chain([0]).collect();
                container.may_run(&path).map_err(|e| format!("{why}; {e}"))?;
            }
            // Windows doesn't know the container yet. (More than once, and whatever it says: if another Chatty has it made
            // at the same moment, it is gone again for an instant or half there, or Windows can't make it for us then.)
            Some(_) if tries <= 8 => {
                not_made = container.make().err().map(|e| format!("; {e}")).unwrap_or_default();
                std::thread::sleep(std::time::Duration::from_millis(50 * (tries - 1)));
            }
            _ => return Err(format!("{why}{not_made} (try {tries})")),
        }
    };
    let limited = closed::close_token(process.0).and_then(|_| {
        // SAFETY: our own handle to its first thread, halted since it was made.
        match unsafe { ResumeThread(thread.0) } {
            u32::MAX => Err(failed("letting it run")),
            _ => Ok(()),
        }
    });
    limited.inspect_err(|_| {
        // SAFETY: it never ran.
        unsafe { TerminateProcess(process.0, 1) };
    })?;
    Ok(Worker { process: Process(process), _job: job })
}

impl Worker {
    pub fn id(&self) -> u32 {
        // SAFETY: only asks.
        unsafe { GetProcessId(self.handle()) }
    }

    /// For waiting until it has ended, together with others. Valid as long as this Worker is.
    pub fn handle(&self) -> HANDLE {
        self.process.handle()
    }

    /// Another handle to it, that doesn't keep it from ending.
    pub(crate) fn copy(&self) -> io::Result<Process> {
        let mut copy = null_mut();
        // SAFETY: a copy of our own handle, for this process.
        match unsafe { DuplicateHandle(GetCurrentProcess(), self.handle(), GetCurrentProcess(), &mut copy, 0, 0, DUPLICATE_SAME_ACCESS) } {
            0 => Err(Error::last_os_error()),
            _ => Ok(Process(Owned(copy))),
        }
    }

    /// How it ended, if it has. (A number like 0xC0000142 says that Windows could not start it.)
    pub fn ended(&self) -> Option<u32> {
        self.process.ended()
    }

    /// Wait for its end, but no longer than so many milliseconds.
    pub fn has_ended_within(&self, at_most: u32) -> bool {
        // SAFETY: our own handle, which may wait.
        unsafe { WaitForSingleObject(self.handle(), at_most) == WAIT_OBJECT_0 }
    }

    /// Hand it what `handle` opens: a pipe's end, a file. It can do with it what this handle can, no more. The number
    /// is what the worker knows it by, to be told over its link.
    pub fn give(&self, handle: Owned) -> io::Result<u64> {
        hand_over(self.handle(), handle)
    }

    /// End it. What the launcher finds then is this code.
    pub fn end(&self, code: u32) {
        self.process.end(code);
    }

    /// A handle that is good for ending it, and for nothing else.
    pub fn may_be_ended(&self) -> io::Result<Owned> {
        weaker(self.handle(), PROCESS_TERMINATE)
    }

    /// For [`hand_over`] to this worker, and good for nothing less: who has it can take what the worker has, too.
    pub fn may_be_given(&self) -> io::Result<Owned> {
        may_be_given(self.handle())
    }
}

/// See [`Worker::may_be_given`].
pub(crate) fn may_be_given(process: HANDLE) -> io::Result<Owned> {
    weaker(process, PROCESS_DUP_HANDLE)
}

fn weaker(process: HANDLE, may: PROCESS_ACCESS_RIGHTS) -> io::Result<Owned> {
    let mut copy = null_mut();
    // SAFETY: a weaker copy of a handle of our own.
    match unsafe { DuplicateHandle(GetCurrentProcess(), process, GetCurrentProcess(), &mut copy, may, 0, 0) } {
        0 => Err(Error::last_os_error()),
        _ => Ok(Owned(copy)),
    }
}

/// Put what `handle` opens into the process `to`. The number is what it is there.
pub(crate) fn hand_over(to: HANDLE, handle: Owned) -> io::Result<u64> {
    let mut theirs = null_mut();
    let source = handle.0;
    std::mem::forget(handle); // closed by the call below, whether it works or not
    let options = DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE;
    // SAFETY: our own handle, given up here, and a process that we have a handle to.
    match unsafe { DuplicateHandle(GetCurrentProcess(), source, to, &mut theirs, 0, 0, options) } {
        0 => Err(Error::last_os_error()),
        _ => Ok(theirs as usize as u64),
    }
}

// --- the worker's side -------------------------------------------------------

/// The part that this process was started as, and its links. None: it is Chatty itself. To be asked before
/// anything else, and once. An error: it was told something else than the launcher says.
pub fn asked() -> Option<Result<(Part, Vec<Owned>), String>> {
    let told = std::env::var_os(PART)?;
    std::env::remove_var(PART);
    let told = told.to_string_lossy();
    let (part, links) = told.split_once(' ').unwrap_or((&told, ""));
    let part = WORKERS.into_iter().find(|&known| name_of(known) == Ok(part));
    let links: Option<Vec<u64>> = links.split(' ').map(|link| link.parse().ok().filter(|&link| link != 0)).collect();
    let told = part.zip(links).map(|(part, links)| (part, links.into_iter().map(given).collect()));
    Some(told.ok_or_else(|| format!("the variable {PART} was set")))
}

/// What the launcher gave this process, by the number that it told. To be called once for each.
pub fn given(number: u64) -> Owned {
    Owned(number as usize as HANDLE)
}

// --- pipes -------------------------------------------------------------------

/// A pipe that one process of Chatty can take the other end of. There is only ever one end to take: if another
/// program was faster, that fails, and nothing goes through it.
pub struct Offer {
    pub ours: Owned,
    /// To be told to the one who shall take it.
    pub name: String,
}

/// Make one. Its name can't be guessed, and nobody else may open it but you (and so your other programs).
pub fn offer() -> io::Result<Offer> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| Error::other(e.to_string()))?;
    let name = hex::encode(random);
    let list = closed::AccessList::new("D:P(A;;GA;;;OW)").ok_or_else(Error::last_os_error)?;
    let open = PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED;
    let mode = PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // SAFETY: a name that ends with a zero, and an access list that lives through the call. Owned closes the pipe.
    let ours = Owned(unsafe { CreateNamedPipeW(path_of(&name).as_ptr(), open, mode, 1, PIPE_SIZE, PIPE_SIZE, 0, &list.attributes()) });
    if !ours.is_open() {
        return Err(Error::last_os_error());
    }
    Ok(Offer { ours, name })
}

/// The path that a pipe has. Only what [`offer`] makes up is a name, so that no other path can be told.
fn path_of(name: &str) -> Vec<u16> {
    wide(&format!(r"\\.\pipe\chatty-{name}"))
}

/// Take the other end of what the process with the number `from` offered.
pub fn take(name: &str, from: u32) -> io::Result<Owned> {
    if name.len() != 32 || !name.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::other("no name of a pipe"));
    }
    // Whoever is at the other end learns nothing about us from Windows, and can't act as us.
    let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
    // SAFETY: a name that ends with a zero; Owned closes the handle.
    let end =
        Owned(unsafe { CreateFileW(path_of(name).as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, null(), OPEN_EXISTING, flags, null_mut()) });
    if !end.is_open() {
        return Err(Error::last_os_error());
    }
    let mut server = 0;
    // SAFETY: our own handle; the number goes to a variable of ours.
    match unsafe { GetNamedPipeServerProcessId(end.0, &mut server) } {
        0 => Err(Error::last_os_error()),
        _ if server != from => Err(Error::other("another program offered this pipe")),
        _ => Ok(end),
    }
}

impl Offer {
    /// Our end, once the process with the number `by` said that it has the other.
    pub fn taken(self, by: u32) -> io::Result<Owned> {
        let mut client = 0;
        // SAFETY: our own handle; the number goes to a variable of ours.
        match unsafe { GetNamedPipeClientProcessId(self.ours.0, &mut client) } {
            0 => Err(Error::last_os_error()),
            _ if client != by => Err(Error::other("another program took this pipe")),
            _ => Ok(self.ours),
        }
    }
}

/// The number of the process that made this pipe: the launcher made all that a worker begins with. 0: Windows doesn't say.
pub(crate) fn made_by(end: &Owned) -> u32 {
    let mut server = 0;
    // SAFETY: our own handle; the number goes to a variable of ours.
    match unsafe { GetNamedPipeServerProcessId(end.0, &mut server) } {
        0 => 0,
        _ => server,
    }
}

/// Both ends of a pipe, in this process: one to keep, one to give.
pub fn pipe() -> io::Result<(Owned, Owned)> {
    let own = std::process::id();
    let offer = offer()?;
    let theirs = take(&offer.name, own)?;
    Ok((offer.taken(own)?, theirs))
}

/// A pipe that goes one way: its end to read from, and the one to write to. (Not the standard library's: that has no
/// access list of its own, so in a process that is closed Windows would give it one by which not even we can open it.)
pub fn one_way() -> io::Result<(Owned, Owned)> {
    let list = closed::AccessList::new("D:P(A;;GA;;;OW)").ok_or_else(Error::last_os_error)?;
    let (mut from, mut to) = (null_mut(), null_mut());
    // SAFETY: the two handles go to variables of ours, and the access list lives through the call.
    match unsafe { CreatePipe(&mut from, &mut to, &list.attributes(), 0) } {
        0 => Err(Error::last_os_error()),
        _ => Ok((Owned(from), Owned(to))),
    }
}

/// The end of a pipe that [`offer`] or [`pipe`] gave first, to read and write. Within a tokio runtime.
pub fn near(end: Owned) -> io::Result<NamedPipeServer> {
    let handle = end.0;
    std::mem::forget(end);
    // SAFETY: an end of a pipe opened for overlapped use, given up here to what then owns it.
    unsafe { NamedPipeServer::from_raw_handle(handle) }
}

/// The other end, from [`take`] or [`pipe`]. (Good for either: the two differ only in who made them.)
pub fn far(end: Owned) -> io::Result<NamedPipeClient> {
    let handle = end.0;
    std::mem::forget(end);
    // SAFETY: as above.
    unsafe { NamedPipeClient::from_raw_handle(handle) }
}

/// Copy between a connection and the pipe of the worker that uses it, until either ends. A pipe can't
/// say that only one direction is over, so then both are.
pub async fn relay(mut connection: TcpStream, pipe: NamedPipeServer) {
    let (from_net, mut to_net) = connection.split();
    let (from_worker, mut to_worker) = tokio::io::split(pipe);
    let mut from_net = BufReader::with_capacity(PIPE_SIZE as usize, from_net);
    let mut from_worker = BufReader::with_capacity(PIPE_SIZE as usize, from_worker);
    // How it ended makes no difference to the other side: it sees the end.
    tokio::select! {
        _ = tokio::io::copy_buf(&mut from_net, &mut to_worker) => {}
        _ = tokio::io::copy_buf(&mut from_worker, &mut to_net) => {}
    }
    let _ = to_net.shutdown().await;
}

#[cfg(test)]
mod tests;
