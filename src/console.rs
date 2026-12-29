// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The console on Windows, which Chatty has only where it speaks in a terminal.
//!
//! Chatty is one program that does both: `chatty` in a terminal prints there, and the shell waits for it, which it
//! does only for a program that Windows counts among those of the console. For such a program Windows also opens a
//! console when it is started from the menu. Two things keep that one away where Chatty shows its own window:
//!
//! * From Windows 11 24H2 on, `assets/chatty.manifest` tells Windows to open none. So Chatty has to ask for it itself
//!   where it needs one, for a command that is started outside a terminal, and gets it if whoever started it wanted one.
//! * An older Windows doesn't know that word, and opens it all the same, before Chatty's first instruction. Chatty leaves
//!   it at once, which closes it, and its menu entry has Windows open it minimized (see `install`): you see no more than
//!   its button in the taskbar for a moment.
//!
//! What goes wrong before there is a window, nobody would see then. So the first process of Chatty keeps what it and the
//! others say to standard error, and shows that in a message box if Chatty ends with an error.
//!
//! Elsewhere, none of this does anything.

/// To be called first of all, with what Chatty was started with (without its name).
pub fn begin(arguments: &[String]) -> Unheard {
    #[cfg(windows)]
    return Unheard(windows::begin(crate::cli::own_window(arguments)));
    #[cfg(not(windows))]
    {
        let _ = arguments;
        Unheard()
    }
}

/// What Chatty says to nobody.
#[cfg(windows)]
pub struct Unheard(Option<windows::Kept>);
#[cfg(not(windows))]
pub struct Unheard();

impl Unheard {
    /// Chatty ends with this status: if that is an error, show what was said.
    pub fn end(self, status: i32) -> i32 {
        #[cfg(windows)]
        if let (Some(kept), true) = (self.0, status != 0) {
            kept.show();
        }
        status
    }
}

/// Whether this process has a console.
#[cfg(windows)]
pub(crate) fn here() -> bool {
    windows::sharing() > 0
}

/// The end of what was said, as it is shown: a few lines, and nothing in them that isn't text.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn last_lines(said: &[u8]) -> String {
    const LINES: usize = 8;
    const LINE: usize = 300;
    let said = String::from_utf8_lossy(said);
    let mut lines: Vec<String> =
        said.lines().map(|line| crate::protocol::printable(line.trim(), LINE)).filter(|line| !line.is_empty()).collect();
    lines.drain(..lines.len().saturating_sub(LINES));
    lines.join("\n")
}

#[cfg(windows)]
pub(crate) use windows::Kept;

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use crate::winapi::*;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    use windows_sys::Win32::System::Console::*;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK, MB_SETFOREGROUND};

    pub fn begin(own_window: bool) -> Option<Kept> {
        if !own_window {
            ask_for_one();
            return None;
        }
        if sharing() == 1 {
            leave();
        }
        Kept::new()
    }

    /// How many processes have the console of this one: none if it has no console.
    pub fn sharing() -> u32 {
        let mut processes = [0; 2];
        // SAFETY: at most as many numbers as there is room for are written.
        unsafe { GetConsoleProcessList(processes.as_mut_ptr(), processes.len() as u32) }
    }

    /// Have the console that Windows would have opened without the manifest: none for a process that was started
    /// without one, and the one that it has already stays.
    fn ask_for_one() {
        /// `AllocConsoleWithOptions`: without options, as whoever started this process wanted it.
        type Ask = unsafe extern "system" fn(options: *const core::ffi::c_void, result: *mut i32) -> i32;
        // SAFETY: kernel32 is in every process, and stays. Older ones lack the function: there Windows opened a console
        // itself. Its type is as Microsoft describes it, and both pointers may be null.
        unsafe {
            let kernel32 = GetModuleHandleW(wide("kernel32.dll").as_ptr());
            if let Some(ask) = GetProcAddress(kernel32, c"AllocConsoleWithOptions".as_ptr().cast()) {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, Ask>(ask)(null(), null_mut());
            }
        }
    }

    /// Leave a console that is there for this process alone: that closes it.
    fn leave() {
        // SAFETY: only asks for the handles this process has, and what they are. Those of the console mean nothing once
        // it is left, and something else could get their numbers.
        unsafe {
            for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                let mut mode = 0;
                if GetConsoleMode(GetStdHandle(which), &mut mode) != 0 {
                    SetStdHandle(which, null_mut());
                }
            }
            FreeConsole();
        }
    }

    /// Where standard error goes, for as long as Chatty runs. (Nobody reads it before the end: there is room for far
    /// more than Chatty says, and no thread, which another program could open before Chatty is closed.)
    pub struct Kept(Owned);

    const ROOM: u32 = 1 << 20;

    impl Kept {
        /// None if standard error goes somewhere already, as in the processes that the first one starts.
        fn new() -> Option<Kept> {
            // SAFETY: only asks for the handle.
            if !unsafe { GetStdHandle(STD_ERROR_HANDLE) }.is_null() {
                return None;
            }
            let (kept, theirs) = Kept::pipe()?;
            // SAFETY: an open handle, which is given up here, and stays open as standard error.
            unsafe { SetStdHandle(STD_ERROR_HANDLE, theirs.into_raw()) };
            Some(kept)
        }

        /// And the end to write to. Whoever has that can fill it, and then waits: so a part that may be a stranger's by now gets one of
        /// its own, and never keeps another from saying something.
        pub fn pipe() -> Option<(Kept, Owned)> {
            let (mut ours, mut theirs) = (null_mut(), null_mut());
            // SAFETY: a pipe whose ends are ours alone, and closed by Owned.
            (unsafe { CreatePipe(&mut ours, &mut theirs, null(), ROOM) } != 0).then(|| (Kept(Owned(ours)), Owned(theirs)))
        }

        /// What was said until now. It returns at once.
        pub fn said(&self) -> Vec<u8> {
            let (mut waiting, mut read) = (0, 0);
            // SAFETY: reads no more than waits there, so it returns at once, and into a buffer of that size.
            unsafe {
                PeekNamedPipe(self.0 .0, null_mut(), 0, null_mut(), &mut waiting, null_mut());
                let mut said = vec![0; waiting as usize];
                if waiting == 0 || ReadFile(self.0 .0, said.as_mut_ptr(), waiting, &mut read, null_mut()) == 0 {
                    return vec![];
                }
                said.truncate(read as usize);
                said
            }
        }

        pub fn show(&self) {
            let said = super::last_lines(&self.said());
            if !said.is_empty() {
                // SAFETY: two texts that end with a zero, and no window that it belongs to.
                unsafe { MessageBoxW(null_mut(), wide(&said).as_ptr(), wide("Chatty").as_ptr(), MB_OK | MB_ICONERROR | MB_SETFOREGROUND) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_end_of_what_was_said_is_shown() {
        assert_eq!(super::last_lines(b""), "");
        assert_eq!(super::last_lines(b"\r\n \n"), "");
        assert_eq!(super::last_lines(b"error: no\x1b[2J room\r\n\nTry \xff again\n"), "error: no\u{fffd}[2J room\nTry \u{fffd} again");
        let many: String = (0..100).map(|n| format!("line {n}\n")).collect();
        let shown = super::last_lines(many.as_bytes());
        assert!(shown.starts_with("line 92\n") && shown.ends_with("line 99"), "{shown}");
        assert!(super::last_lines(&[b'a'; 5000]).chars().count() < 400);
    }
}
