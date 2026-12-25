// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! On Windows and Linux, `chatty` is two processes: a small starter, and the Chatty that it creates.
//!
//! # Windows
//!
//! Windows closes a process to your other programs by an access list. One that starts as usual gets
//! an open list, and can only close itself once it runs. A program that opened it before that, or that
//! started it, keeps what it got: it could read Chatty's memory for as long as Chatty is open.
//! So the starter creates the real Chatty with closed lists: the process, its first thread, its token,
//! and every thread it makes later. Nobody can open that one, from before its first instruction. The
//! starter itself has a handle to it that can do everything, as whoever creates a process does. It
//! swaps that for one that can only wait, before Chatty runs. After that it passes on how Chatty
//! ended, and holds no secrets.
//!
//! What this leaves: the starter is an ordinary program until it has closed itself. One that gets
//! into it before it has given up its handle still gets into Chatty. That is a race of a moment, at each
//! start, in place of an open door. Chatty looks for the handle that such a program would hold as its
//! watch begins (see `integrity`), and doesn't unlock your keys next to one.
//!
//! # Linux
//!
//! Linux closes a locked Chatty by the mode of its file, from the first instruction (see `lockdown::sums`),
//! but not one that isn't locked. And who starts Chatty under a debugger can still have it do as they
//! like, so also open itself, and let go. So the starter only closes itself, and has Chatty go on in a
//! child, with memory that was never open to anyone. Whoever opened the starter's to read has nothing
//! in it. What they changed in the starter before is in the child too: so a locked Chatty that was
//! opened as it started keeps your keys locked (`hardening::closed_from_start`).
//!
//! What this leaves: who starts a program controls it until its first instruction, and no program can
//! always tell that from inside. The kernel guard doesn't let it begin.
//!
//! Elsewhere there is no starter.

/// Go on as the starter, if that is what this process is to be: Some is how Chatty ended.
/// None: this process is Chatty itself. To be called before anything else, and before there is a thread.
pub fn run(arguments: &[String]) -> Option<i32> {
    #[cfg(windows)]
    return windows::run(arguments);
    #[cfg(target_os = "linux")]
    return linux::run(arguments);
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = arguments;
        None
    }
}

/// Whether Chatty was closed to other programs before its first instruction, or why not.
/// None where that is not up to a starter.
pub fn closed_from_start() -> Option<Result<(), String>> {
    #[cfg(windows)]
    return Some(windows::closed_from_start());
    #[cfg(not(windows))]
    None
}

/// Why the starter could not close Chatty before its first instruction, if it tried and could not.
pub fn failed() -> Option<String> {
    #[cfg(windows)]
    return windows::failed();
    #[cfg(not(windows))]
    None
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux {
    use std::io::Error;
    use std::ptr::null_mut;

    /// What someone may send the process that they started, and mean Chatty.
    /// (Not what stops it, as Ctrl-Z does: the terminal sends that to both.)
    const PASSED_ON: [libc::c_int; 8] =
        [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGUSR1, libc::SIGUSR2, libc::SIGWINCH, libc::SIGCONT];

    pub fn run(arguments: &[String]) -> Option<i32> {
        // `wipe --wait-for` (cli/wipe.rs) waits for a child of the very process it is run in, and does nothing else.
        let waits = matches!(arguments, [_, _, wipe, wait, pid] if wipe == "wipe" && wait == "--wait-for" && pid.parse::<u32>().is_ok())
            && arguments[0] == "--home";
        let as_it_is = crate::integrity::allow_debugging() || crate::cli::for_administrator(arguments);
        if as_it_is || waits {
            return None;
        }
        crate::lockdown::sums::look_at_birth(); // before this process closes itself
        start().unwrap_or_else(|why| {
            eprintln!("error: Chatty can't go on in memory that was never open to other programs, so it does not start: {why}");
            Some(1)
        })
    }

    /// Go on in a child: there this gives None. Here it waits for how that ended.
    fn start() -> Result<Option<i32>, String> {
        let failed = |what: &str| format!("{what}: {}", Error::last_os_error());
        // SAFETY: plain numbers, and sets of signals that sigemptyset fills in before their use. Nothing has
        // started a thread yet, so the child of fork is whole, and may do anything.
        unsafe {
            if libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) != 0 {
                return Err(failed("the system does not close it"));
            }
            // Whoever started Chatty may have had it ignore this: then nobody would hear how the child ended.
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);
            let (mut waited_for, mut before) = (std::mem::zeroed(), std::mem::zeroed());
            libc::sigemptyset(&mut waited_for);
            for signal in PASSED_ON.into_iter().chain([libc::SIGCHLD]) {
                libc::sigaddset(&mut waited_for, signal);
            }
            // (before the fork, so that none is lost on the way)
            libc::sigprocmask(libc::SIG_BLOCK, &waited_for, &mut before);
            let starter = libc::getpid();
            match libc::fork() {
                -1 => Err(failed("the system refuses it a process")),
                0 => {
                    // End one, and the other ends too.
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 || libc::getppid() != starter {
                        return Err("it would outlive its starter".into());
                    }
                    libc::sigprocmask(libc::SIG_SETMASK, &before, null_mut());
                    crate::hardening::closed_by_starter();
                    Ok(None)
                }
                chatty => wait(chatty, &waited_for).map(Some),
            }
        }
    }

    /// Wait until `chatty` has ended, and pass on what is sent to this process meanwhile.
    fn wait(chatty: libc::pid_t, signals: &libc::sigset_t) -> Result<i32, String> {
        loop {
            let mut status = 0;
            // SAFETY: asks about our own child, and writes its status into an integer of ours.
            match unsafe { libc::waitpid(chatty, &mut status, libc::WNOHANG | libc::WUNTRACED) } {
                0 => {}
                -1 => return Err(format!("it can't wait for Chatty: {}", Error::last_os_error())),
                _ if libc::WIFSTOPPED(status) => {
                    // Whoever waits for this process should see it stop too, as a shell does.
                    // SAFETY: stops this process, until someone has it go on.
                    unsafe { libc::raise(libc::SIGSTOP) };
                    continue;
                }
                _ if libc::WIFSIGNALED(status) => return Ok(end_by(libc::WTERMSIG(status))),
                _ => return Ok(libc::WEXITSTATUS(status)),
            }
            // SAFETY: all zeros is a valid value of this plain struct, and the call fills it in. The child
            // is ours and not waited for yet, so its number is still its own.
            unsafe {
                let mut sent: libc::siginfo_t = std::mem::zeroed();
                let signal = libc::sigwaitinfo(signals, &mut sent);
                // Those of the terminal go to both already.
                let by_a_program = sent.si_code <= 0;
                if signal > 0 && signal != libc::SIGCHLD && by_a_program {
                    libc::kill(chatty, signal);
                }
            }
        }
    }

    /// End as Chatty did, so that who started it sees which signal it was.
    fn end_by(signal: libc::c_int) -> i32 {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: plain numbers, a valid rlimit, and a set of signals that sigemptyset fills in first.
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &none); // nothing of it goes to a file
            libc::signal(signal, libc::SIG_DFL);
            let mut only = std::mem::zeroed();
            libc::sigemptyset(&mut only);
            libc::sigaddset(&mut only, signal);
            libc::raise(signal);
            libc::sigprocmask(libc::SIG_UNBLOCK, &only, null_mut());
        }
        128 + signal
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use crate::hardening::windows as closed;
    use crate::winapi::*;
    use std::ffi::c_void;
    use std::io::{Error, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED};
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
    use windows_sys::Win32::System::Environment::GetCommandLineW;
    use windows_sys::Win32::System::Threading::*;

    /// Has the number of the pipe from the starter. Only Chatty's own word to itself: that Chatty
    /// was closed from the start is asked of Windows.
    const PIPE: &str = "CHATTY_STARTER_PIPE";

    /// Before that number, where the variable was set already when the starter began.
    const AGAIN: &str = "again ";

    static CLOSED_FROM_START: OnceLock<Result<(), String>> = OnceLock::new();

    pub fn closed_from_start() -> Result<(), String> {
        CLOSED_FROM_START.get().cloned().unwrap_or_else(|| Err("nothing closed it".into()))
    }

    pub fn failed() -> Option<String> {
        CLOSED_FROM_START.get()?.clone().err()
    }

    pub fn run(arguments: &[String]) -> Option<i32> {
        if crate::integrity::allow_debugging() || crate::cli::for_administrator(arguments) {
            return None;
        }
        // (as it is: what is no text was not set by the starter either)
        let set = std::env::var_os(PIPE).map(|pipe| pipe.to_string_lossy().into_owned());
        std::env::remove_var(PIPE); // not for the programs that Chatty starts
                                    // Whoever starts Chatty can set any variable, to have it do without the starter. Then this process is
                                    // open. It is the starter all the same, but once: if the one it makes is open too, that one says so.
        let open = closed::still_open().is_none_or(|open| open.process);
        let again = set.as_ref().is_some_and(|pipe| pipe.starts_with(AGAIN));
        let begun = match set {
            Some(pipe) if !open => begin(pipe.trim_start_matches(AGAIN)),
            Some(_) if again => Err(format!("the variable {PIPE} was set, or Windows did not close it")),
            set => match start(set.is_some()) {
                Ok(code) => return Some(code),
                Err(why) => Err(format!("its starter could not make it so ({why})")),
            },
        };
        let _ = CLOSED_FROM_START.set(begun);
        None
    }

    // --- Chatty's side ---

    /// Hear from the starter, and end when it ends: whoever closes the one means the other.
    fn begin(pipe: &str) -> Result<(), String> {
        let bad = || "its starter said nothing it understands".to_owned();
        let pipe = pipe.parse::<usize>().ok().filter(|&pipe| pipe != 0).ok_or_else(bad)?;
        // SAFETY: the starter put this handle here for us alone, and we close it once. Were it another's,
        // reading would only fail, or take what was meant for that.
        let mut pipe = unsafe { std::fs::File::from_raw_handle(pipe as *mut c_void) };
        let mut token = [0u8; 8];
        pipe.read_exact(&mut token).map_err(|_| bad())?;
        closed::adopt_token(u64::from_le_bytes(token) as usize);
        let watch = std::thread::Builder::new().name("chatty-starter".into()).spawn(move || {
            let _ = pipe.read(&mut token); // nothing more comes: it returns when the starter has ended
            crate::tor::stop_all();
            std::process::exit(1);
        });
        watch.map(drop).map_err(|e| format!("the system refuses it a thread: {e}"))
    }

    // --- the starter's side ---

    /// Ctrl-C is for Chatty, which hears it too. When the window closes, stay until Chatty has ended
    /// (Windows ends both if that takes too long): it ends once the starter has.
    unsafe extern "system" fn leave_it_to_chatty(event: u32) -> i32 {
        if event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
        1
    }

    /// Create Chatty, closed, and wait for how it ends. An error: it never ran.
    fn start(again: bool) -> Result<i32, String> {
        closed::restrict_access();
        closed::protect_threads();
        let failed = |what: &str| format!("{what}: {}", Error::last_os_error());
        let (theirs, mut ours) = std::io::pipe().map_err(|e| format!("a pipe: {e}"))?;
        // Chatty gets these handles and no others that this process may have been given.
        let mut handles = Vec::new();
        let mut to_give = |handle: HANDLE| {
            let copy = inheritable(handle);
            let value = copy.0;
            if copy.is_open() {
                handles.push(copy);
            }
            value
        };
        let mut info = STARTUPINFOEXW::default();
        info.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        // SAFETY: only asks for the handles this process has.
        unsafe {
            info.StartupInfo.hStdInput = to_give(GetStdHandle(STD_INPUT_HANDLE));
            info.StartupInfo.hStdOutput = to_give(GetStdHandle(STD_OUTPUT_HANDLE));
            info.StartupInfo.hStdError = to_give(GetStdHandle(STD_ERROR_HANDLE));
        }
        let pipe = to_give(theirs.as_raw_handle());
        drop(theirs);
        if pipe.is_null() {
            return Err(failed("a pipe for it"));
        }
        let given: Vec<HANDLE> = handles.iter().map(|handle| handle.0).collect();
        // SAFETY: a function of ours that stays where it is.
        unsafe { SetConsoleCtrlHandler(Some(leave_it_to_chatty), 1) };
        std::env::set_var(PIPE, format!("{}{}", if again { AGAIN } else { "" }, pipe as usize));
        // An older Windows may not know all of these rules: Chatty sets them itself, too, and looks whether they hold.
        let made = create(&mut info, &given, Some(RULES)).or_else(|(why, code)| match code {
            Some(ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED) => create(&mut info, &given, None).map_err(|(why, _)| why),
            _ => Err(why),
        });
        std::env::remove_var(PIPE);
        let made = made.and_then(|(process, thread)| close_and_run(process, thread, &mut ours)).inspect_err(|_| {
            // SAFETY: only takes back the function given above.
            unsafe { SetConsoleCtrlHandler(Some(leave_it_to_chatty), 0) };
        })?;
        drop(handles); // so that whoever reads what Chatty says sees where it ends
        let mut code = 1;
        // SAFETY: our own handle, which may wait and ask.
        unsafe {
            WaitForSingleObject(made.0, INFINITE);
            GetExitCodeProcess(made.0, &mut code);
        }
        Ok(code as i32)
    }

    /// A copy of `handle` that a new process can get. Not open if there is none.
    fn inheritable(handle: HANDLE) -> Owned {
        let mut copy = null_mut();
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            // SAFETY: a copy of a handle of our own.
            unsafe { DuplicateHandle(GetCurrentProcess(), handle, GetCurrentProcess(), &mut copy, 0, 1, DUPLICATE_SAME_ACCESS) };
        }
        Owned(copy)
    }

    /// What Windows is to refuse in Chatty from its first instruction on: hooks, code made at run time,
    /// jumps to where no function begins, and DLLs from the network, from files of low integrity, or
    /// from elsewhere when System32 has them. (Not yet "only Microsoft's DLLs": it could count chatty.exe
    /// among them. `hardening` turns that on.)
    const RULES: u64 = 1 << 32 // PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON, ..
        | 1 << 36 // PROHIBIT_DYNAMIC_CODE
        | 1 << 40 // CONTROL_FLOW_GUARD
        | 1 << 52 // IMAGE_LOAD_NO_REMOTE
        | 1 << 56 // IMAGE_LOAD_NO_LOW_LABEL
        | 1 << 60; // IMAGE_LOAD_PREFER_SYSTEM32

    /// This program again, closed, and halted before its first instruction: the process and its thread.
    /// An error comes with its number, if it is Windows'.
    fn create(info: &mut STARTUPINFOEXW, handles: &[HANDLE], rules: Option<u64>) -> Result<(Owned, Owned), (String, Option<u32>)> {
        let failed = |what: &str| {
            let error = Error::last_os_error();
            (format!("{what}: {error}"), error.raw_os_error().map(|code| code as u32))
        };
        let program = std::env::current_exe().map_err(|e| (format!("its program: {e}"), None))?;
        let program: Vec<u16> = program.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: Windows' own copy of the command line, which ends with a zero; read into one that may be changed.
        let mut line: Vec<u16> = unsafe {
            let line = GetCommandLineW();
            (0..).map(|at| *line.add(at)).take_while(|&c| c != 0).chain([0]).collect()
        };
        let lists = (closed::AccessList::new(closed::PROCESS_SDDL), closed::AccessList::new(closed::THREAD_SDDL));
        let (Some(for_process), Some(for_thread)) = lists else { return Err(failed("an access list")) };
        let mut made = PROCESS_INFORMATION::default();
        let mut size = 0;
        // SAFETY: the list of attributes gets the room it asks for, aligned for pointers. What it points to
        // (`handles`, `rules`) and everything else lives until the process is made.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size); // says how much room
            let mut room = vec![0usize; size.div_ceil(size_of::<usize>())];
            info.lpAttributeList = room.as_mut_ptr().cast();
            if InitializeProcThreadAttributeList(info.lpAttributeList, 2, 0, &mut size) == 0 {
                return Err(failed("its attributes"));
            }
            let set = |what: u32, value: *const c_void, size: usize| {
                UpdateProcThreadAttribute(info.lpAttributeList, 0, what as usize, value, size, null_mut(), null()) != 0
            };
            let ready = set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.as_ptr().cast(), size_of_val(handles))
                && rules.as_ref().is_none_or(|rules| set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, (&raw const *rules).cast(), 8));
            let created = ready
                && CreateProcessW(
                    program.as_ptr(),
                    line.as_mut_ptr(),
                    &for_process.attributes(),
                    &for_thread.attributes(),
                    1,
                    CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
                    null(),
                    null(),
                    (&raw const *info).cast(),
                    &mut made,
                ) != 0;
            let why = failed("creating it"); // before anything else fails
            DeleteProcThreadAttributeList(info.lpAttributeList);
            info.lpAttributeList = null_mut();
            created.then(|| (Owned(made.hProcess), Owned(made.hThread))).ok_or(why)
        }
    }

    /// Close Chatty's token, give up what we may do to it, and let it run: what is left can only wait
    /// for it. If any of that fails, it ends without having run.
    fn close_and_run(process: Owned, thread: Owned, pipe: &mut impl Write) -> Result<Owned, String> {
        let closed = closed::close_token_of(process.0).and_then(|token| {
            pipe.write_all(&(token as u64).to_le_bytes()).map_err(|e| format!("telling it: {e}"))?;
            let mut weak = null_mut();
            let may = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;
            // SAFETY: a weaker copy of our own handle, or none.
            let copied = unsafe { DuplicateHandle(GetCurrentProcess(), process.0, GetCurrentProcess(), &mut weak, may, 0, 0) };
            (copied != 0).then_some(Owned(weak)).ok_or_else(|| format!("a weaker handle: {}", Error::last_os_error()))
        });
        let weak = closed.inspect_err(|_| {
            // SAFETY: it never ran.
            unsafe { TerminateProcess(process.0, 1) };
        })?;
        drop(process); // the strong handle, before Chatty has any secret
                       // SAFETY: our own handle to its first thread, halted since it was made.
        if unsafe { ResumeThread(thread.0) } == u32::MAX {
            let why = format!("letting it run: {}", Error::last_os_error());
            // SAFETY: it never ran.
            unsafe { TerminateProcess(weak.0, 1) };
            return Err(why);
        }
        Ok(weak)
    }
}
