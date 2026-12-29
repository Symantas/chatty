// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Windows' own windows for picking a file, and for the question about one that was dropped, in a process of their own.
//!
//! The first of them loads DLLs of other programs (whatever adds to the Explorer), so none of Chatty's parts opens it. The
//! launcher starts Chatty's program once more, only for this: it gets the writing end of a pipe and nothing else, holds
//! no secret, and ends once it has answered, or when the launcher ends. It keeps to weaker rules than the parts do, or
//! those DLLs would not load.
//!
//! A hostile DLL in it can do no more than name a file, as any program of yours could if it moved your mouse. The
//! launcher opens what is named only as it opens any file of yours, and you see its name in Chatty's window and
//! say yes there before it is sent. For the question it could say yes for you: but it can't name the file that is asked about, and
//! whoever is in the window part has no way into this process.
#![allow(unsafe_code)]

use std::ffi::OsString;
use std::fs::File;
use std::io::{Error, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::FromRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};

use windows_sys::core::w;
use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::Controls::Dialogs::*;
use windows_sys::Win32::UI::HiDpi::{SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, CreateWindowExW, GetSystemMetrics, MessageBoxW, SetForegroundWindow, ASFW_ANY, IDYES, MB_DEFBUTTON2,
    MB_ICONQUESTION, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO, SM_CXSCREEN, SM_CYSCREEN, WS_EX_APPWINDOW, WS_POPUP, WS_VISIBLE,
};

use crate::hardening::windows::while_starting;
use crate::parts::start::only_ours;
use crate::sandbox::windows::{inheritable, one_way};
use crate::winapi::{wide, Owned, HANDLE};

/// Has Chatty's program be this process, with the number of its pipe after it.
const PICKS: &str = "--pick-a-file";

/// The same for the question whether to send a file. A second pipe, whose number comes after the first, has its words.
const ASKS: &str = "--send-a-file";

/// The longest path that Windows has, in UTF-16 units, with the zero at its end.
const LONGEST: usize = 1 << 15;

/// What Windows is to refuse there: DLLs from the network and from files of low integrity. The rest is said to be off, as this
/// process has it on: the DLLs of others need hooks, code made at run time, and no signature of Microsoft's.
const FEW_RULES: u64 = 2 << 32 // PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_OFF, ..
    | 2 << 36 // PROHIBIT_DYNAMIC_CODE
    | 2 << 44 // BLOCK_NON_MICROSOFT_BINARIES
    | 1 << 52 // IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
    | 1 << 56; // IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON

fn failed(what: &str) -> String {
    format!("{what}: {}", Error::last_os_error())
}

/// Let the process with this number bring its window to the front, or Windows' question about it, and no other: for that the one in
/// front has to agree, or the one that it named before. (Where this process may not say so itself, nothing happens.)
pub(crate) fn may_come_to_front(process: u32) {
    // (the largest number stands for every program, and 0 is none)
    if process != 0 && process != ASFW_ANY {
        // SAFETY: a plain number.
        unsafe { AllowSetForegroundWindow(process) };
    }
}

// --- the launcher's side ---

/// Have the person pick a file, and wait for that. None: they picked none.
pub fn pick() -> Result<Option<PathBuf>, String> {
    let (from, to) = one_way().map_err(|e| format!("a pipe: {e}"))?;
    // SAFETY: our own end, given up here to the file that then closes it.
    let from = unsafe { File::from_raw_handle(from.into_raw()) };
    let _until_heard = start(PICKS, &[to]).map_err(|why| format!("cannot open Windows' window for picking a file: {why}"))?;
    hear(from)
}

/// Ask the person this, and wait for the answer. An error: there was none.
pub fn confirm(question: &str) -> Result<bool, String> {
    let cannot = |why: String| format!("cannot open Windows' question about it: {why}");
    let ((from, to), (words, tells)) = (one_way().map_err(|e| cannot(e.to_string()))?, one_way().map_err(|e| cannot(e.to_string()))?);
    // SAFETY: our own ends, given up here to the files that then close them.
    let (mut from, mut tells) = unsafe { (File::from_raw_handle(from.into_raw()), File::from_raw_handle(tells.into_raw())) };
    let _until_heard = start(ASKS, &[to, words]).map_err(cannot)?;
    tells.write_all(question.as_bytes()).map_err(|e| cannot(e.to_string()))?;
    drop(tells);
    let mut said = [0];
    from.read_exact(&mut said).map_err(|_| "Windows' question about it ended without an answer".to_owned())?;
    Ok(said == [YES])
}

/// Any other byte is a no.
const YES: u8 = b'y';
/// No question is longer, in bytes.
const LONGEST_QUESTION: u64 = 16 << 10;

/// Start it for `what`, with these ends of pipes, which are closed here. It ends when what this gives is dropped.
fn start(what: &str, pipes: &[Owned]) -> Result<Owned, String> {
    let program = std::env::current_exe().map_err(|e| format!("its program: {e}"))?;
    let program: Vec<u16> = program.as_os_str().encode_wide().chain([0]).collect();
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // It ends with its job, and without a word if it crashes. What you open from its window is yours, and stays.
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
    let size = size_of_val(&limits) as u32;
    // SAFETY: a job without a name, which Owned closes, and a structure of our own with its size.
    let job = unsafe {
        let job = Owned(CreateJobObjectW(null(), null()));
        if !job.is_open() || SetInformationJobObject(job.0, JobObjectExtendedLimitInformation, (&raw const limits).cast(), size) == 0 {
            return Err(failed("a job for it"));
        }
        job
    };
    // (nothing else is started meanwhile, which would get the pipe too)
    let (process, thread) = while_starting(|| {
        let given: Vec<Owned> = pipes.iter().map(|pipe| inheritable(pipe.0)).collect();
        create(&program, what, &given, job.0)
    })
    .map_err(|e| e.to_string())??;
    // SAFETY: handles to a process that we made, and to its first thread, halted since.
    unsafe {
        may_come_to_front(GetProcessId(process.0));
        if ResumeThread(thread.0) == u32::MAX {
            let why = failed("letting it run");
            TerminateProcess(process.0, 1);
            return Err(why);
        }
    }
    Ok(job)
}

/// Make the process, halted before its first instruction, in `job` from the start, with `pipes` as the only handles that it gets, and no console.
/// (Not by [`New`](crate::sandbox::windows::New): that closes a process, and gives it our console.)
fn create(program: &[u16], what: &str, pipes: &[Owned], job: HANDLE) -> Result<(Owned, Owned), String> {
    if !pipes.iter().all(Owned::is_open) {
        return Err(failed("its pipe"));
    }
    let (handles, rules): (Vec<HANDLE>, _) = (pipes.iter().map(|pipe| pipe.0).collect(), FEW_RULES);
    let mut line = wide(&handles.iter().fold(format!("chatty {what}"), |line, &pipe| format!("{line} {}", pipe as usize)));
    let mut info = STARTUPINFOEXW::default();
    info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    info.StartupInfo.dwFlags = STARTF_USESTDHANDLES; // none
    let flags = CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | DETACHED_PROCESS;
    let mut made = PROCESS_INFORMATION::default();
    let mut size = 0;
    // SAFETY: the list of attributes gets the room it asks for, aligned for pointers. What it points to and all else lives
    // until the process is made; the texts end with a zero. Owned closes the handles that come out.
    unsafe {
        InitializeProcThreadAttributeList(null_mut(), 3, 0, &mut size); // says how much room
        let mut room = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = room.as_mut_ptr().cast();
        info.lpAttributeList = list;
        if InitializeProcThreadAttributeList(list, 3, 0, &mut size) == 0 {
            return Err(failed("its attributes"));
        }
        let set = |what: u32, value, size| UpdateProcThreadAttribute(list, 0, what as usize, value, size, null_mut(), null()) != 0;
        let created = set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.as_ptr().cast(), size_of_val(&handles[..]))
            && set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, (&raw const rules).cast(), size_of_val(&rules))
            && set(PROC_THREAD_ATTRIBUTE_JOB_LIST, (&raw const job).cast(), size_of::<HANDLE>())
            && CreateProcessW(
                program.as_ptr(),
                line.as_mut_ptr(),
                null(),
                null(),
                1,
                flags,
                null(),
                null(),
                (&raw const info).cast(),
                &mut made,
            ) != 0;
        let why = failed("creating it"); // before anything else fails
        DeleteProcThreadAttributeList(list);
        created.then(|| (Owned(made.hProcess), Owned(made.hThread))).ok_or(why)
    }
}

/// What it says: how many units, then the path in UTF-16. None is said with a length of 0.
fn hear(mut from: impl Read) -> Result<Option<PathBuf>, String> {
    let ended =
        |_| "Windows' window for picking a file ended without an answer. Try again, or drop the file into Chatty's window".to_owned();
    let mut length = [0; 4];
    from.read_exact(&mut length).map_err(ended)?;
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 {
        return Ok(None);
    }
    if length >= LONGEST {
        return Err("Windows' window for picking a file named none that there can be".into());
    }
    let mut path = vec![[0; 2]; length];
    from.read_exact(path.as_flattened_mut()).map_err(ended)?;
    let path: Vec<u16> = path.into_iter().map(u16::from_le_bytes).collect();
    let is_file = !path.contains(&0);
    let path = PathBuf::from(OsString::from_wide(&path));
    match is_file && on_a_disk(&path) {
        true => Ok(Some(path)),
        false => Err("only a file in a folder of this computer or of your network can be sent".into()),
    }
}

/// Whether it is a whole path on a disk or in a shared folder, and leads to no device.
fn on_a_disk(path: &Path) -> bool {
    let Some(Component::Prefix(prefix)) = path.components().next() else { return false };
    path.is_absolute() && !matches!(prefix.kind(), Prefix::DeviceNS(_) | Prefix::Verbatim(_))
}

// --- the side of that process ---

/// Be the process that shows the window, if this is it: Some is how it ended. To be called before anything else.
pub fn run(arguments: &[String]) -> Option<i32> {
    let (what, numbers) = arguments.split_first()?;
    if numbers.len() != [PICKS, ASKS].iter().position(|known| known == what)? + 1 {
        return None;
    }
    let pipe = |number: &String| {
        let pipe = number.parse::<usize>().ok()? as HANDLE;
        // SAFETY: only asks what a handle opens, if there is one with this number. If it is a pipe, the launcher put it here for us
        // alone, and we close it once.
        unsafe { (GetFileType(pipe) == FILE_TYPE_PIPE && only_ours(pipe)).then(|| File::from_raw_handle(pipe)) }
    };
    let (Some(mut answers), false) = (pipe(&numbers[0]), numbers.get(1) == Some(&numbers[0])) else { return Some(1) };
    let said = match numbers.get(1) {
        None => show().map(|path| {
            let length = (path.len() as u32).to_le_bytes();
            length.into_iter().chain(path.into_iter().flat_map(u16::to_le_bytes)).collect()
        }),
        Some(words) => pipe(words).and_then(|words| {
            let mut question = String::new();
            words.take(LONGEST_QUESTION).read_to_string(&mut question).ok()?;
            Some(vec![if ask(&question)? { YES } else { b'n' }])
        }),
    };
    Some(said.is_none_or(|said: Vec<u8>| answers.write_all(&said).is_err()).into())
}

/// Ask, and wait for the person. Enter alone is a no: something was dropped, so a hand is on the mouse. None: it can't be shown.
fn ask(question: &str) -> Option<bool> {
    // (over all windows, as the one that the file came from is in front, and may not let go)
    let style = MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION | MB_SETFOREGROUND | MB_TOPMOST;
    // SAFETY: texts that end with a zero, and no window that it belongs to.
    let said = unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        MessageBoxW(null_mut(), wide(question).as_ptr(), w!("Chatty"), style)
    };
    (said != 0).then_some(said == IDYES)
}

/// Show the window, and wait for the person: the path of the file, or nothing if they picked none. None: it can't be shown.
fn show() -> Option<Vec<u16>> {
    let title = w!("Send a file");
    // (where it starts, before you have picked one; after that Windows knows the folder)
    let folder = std::env::home_dir().map(|home| home.as_os_str().encode_wide().chain([0]).collect::<Vec<u16>>());
    let mut path = vec![0u16; LONGEST];
    // SAFETY: texts that end with a zero and a buffer with its size, which all outlive the calls. The window is of a class
    // that Windows brings, and ends with this process.
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let (x, y) = (GetSystemMetrics(SM_CXSCREEN) / 4, GetSystemMetrics(SM_CYSCREEN) / 4);
        // Without a size: it only gives the other its place on the screen and in the taskbar, and brings it to the front.
        let (none, style) = (null_mut(), WS_POPUP | WS_VISIBLE);
        let owner = CreateWindowExW(WS_EX_APPWINDOW, w!("STATIC"), title, style, x, y, 0, 0, none, none, none, null());
        SetForegroundWindow(owner);
        let mut asked = OPENFILENAMEW {
            lStructSize: size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: owner,
            lpstrFile: path.as_mut_ptr(),
            nMaxFile: path.len() as u32,
            lpstrInitialDir: folder.as_ref().map_or(null(), |folder| folder.as_ptr()),
            lpstrTitle: title,
            Flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT | OFN_HIDEREADONLY,
            ..Default::default()
        };
        if GetOpenFileNameW(&mut asked) == 0 {
            return (CommDlgExtendedError() == 0).then(Vec::new);
        }
    }
    path.truncate(path.iter().position(|&c| c == 0)?);
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(path: &str) -> Vec<u8> {
        let path: Vec<u16> = path.encode_utf16().collect();
        [&(path.len() as u32).to_le_bytes()[..], &path.iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<u8>>()].concat()
    }

    #[test]
    fn what_was_picked_is_a_whole_path_or_nothing() {
        for path in [r"C:\Users\Šarūnas K\a.png", r"\\server\share\a.png", r"\\?\C:\long\a.png", r"\\?\UNC\server\share\a.png"] {
            assert_eq!(hear(&said(path)[..]), Ok(Some(path.into())));
        }
        assert_eq!(hear(&said("")[..]), Ok(None));
        for bad in ["a.png", r"C:a.png", r"\a.png", r"\\.\pipe\a", r"\\?\pipe\a", "C:\\a\0b", "C:\\a\0"] {
            assert!(hear(&said(bad)[..]).is_err(), "{bad:?}");
        }
        let most = format!(r"C:\{}", "a".repeat(LONGEST - 4));
        assert_eq!(hear(&said(&most)[..]), Ok(Some(most.clone().into())));
        assert!(hear(&said(&(most + "a"))[..]).is_err());
        assert!(hear(&u32::MAX.to_le_bytes()[..]).is_err());
        let whole = said(r"C:\a.png");
        for end in 0..whole.len() {
            assert!(hear(&whole[..end]).unwrap_err().contains("without an answer"), "{end}");
        }
    }

    /// (This program does not know the word, as only the starter asks for it: so it ends at once.)
    #[test]
    fn a_window_that_ends_without_an_answer_is_an_error() {
        assert!(pick().unwrap_err().contains("without an answer"));
        assert!(confirm("Send this?").is_err());
    }

    #[test]
    fn only_the_words_of_the_launcher_open_the_window() {
        let run = |arguments: &[&str]| run(&arguments.iter().map(|&argument| argument.to_owned()).collect::<Vec<_>>());
        for others in [&[][..], &[PICKS], &["chat"], &["--profile", "4"], &["--home", PICKS], &[PICKS, "4", "5"], &[ASKS, "4"]] {
            assert_eq!(run(others), None, "{others:?}");
        }
        for bad in ["", "0", "-1", "a", "18446744073709551615", "99999999999999999999"] {
            assert_eq!(run(&[PICKS, bad]), Some(1), "{bad}");
            assert_eq!(run(&[ASKS, bad, bad]), Some(1), "{bad}");
        }
    }
}
