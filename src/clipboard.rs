// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The clipboard. What Chatty puts there stays out of the clipboard's history
//! and off your other devices, where the system lets a program ask for that,
//! and it goes again after a few minutes.

use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use zeroize::Zeroizing;

/// How long what Chatty copied stays on the clipboard, while Chatty runs.
const CLEAR_AFTER: Duration = Duration::from_secs(5 * 60);

/// Put `text` on the clipboard for a few minutes; false if that did not work.
pub fn copy(text: &str) -> bool {
    if is_the_windows() {
        return false;
    }
    #[cfg(target_os = "linux")]
    if let Some(launcher) = crate::parts::launcher::does_the_rest() {
        return launcher.copy(text);
    }
    static COPIES: AtomicU64 = AtomicU64::new(0);
    if !system::put(text) {
        return false;
    }
    let copy = COPIES.fetch_add(1, Ordering::SeqCst) + 1;
    let text = Zeroizing::new(text.to_owned());
    let _ = std::thread::Builder::new().name("chatty-clipboard".into()).spawn(move || {
        std::thread::sleep(CLEAR_AFTER);
        if COPIES.load(Ordering::SeqCst) == copy {
            clear_if(&text); // else a later copy has its own time
        }
    });
    true
}

/// With a window of Chatty's own, that one copies ([`ToWindow::Copy`](crate::surface::ToWindow::Copy)) and pastes, when you press
/// the keys for it. No other part of Chatty gets at the clipboard then.
fn is_the_windows() -> bool {
    #[cfg(any(target_os = "linux", windows))]
    return crate::parts::has_window();
    #[cfg(not(any(target_os = "linux", windows)))]
    false
}

/// Empty the clipboard, if it still has `text`: anything else on it is yours.
fn clear_if(text: &str) {
    // (a program that reads it may add a line's end)
    if !text.is_empty() && paste().trim_end_matches(['\r', '\n']) == text {
        system::clear();
    }
}

/// What text is on the clipboard, or nothing. (Pasting with the terminal's own keys does not come here.)
pub fn paste() -> Zeroizing<String> {
    if is_the_windows() {
        return Zeroizing::default();
    }
    // (on Windows it takes a program to read it; to put text there, it does not)
    #[cfg(any(target_os = "linux", windows))]
    if let Some(launcher) = crate::parts::launcher::does_the_rest() {
        return launcher.paste();
    }
    for mut program in system::readers() {
        if let Ok(output) = program.stdin(Stdio::null()).stderr(Stdio::null()).output() {
            let bytes = Zeroizing::new(output.stdout);
            if output.status.success() {
                return Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());
            }
        }
    }
    Zeroizing::default()
}

fn command(program: impl AsRef<std::ffi::OsStr>, args: &[&str]) -> Command {
    let mut command = Command::new(program);
    command.args(args);
    command
}

/// With the programs that desktops have for it.
#[cfg(not(windows))]
mod system {
    use super::*;
    use crate::lockdown::system_program;
    use std::io::Write;

    type Program = (&'static str, &'static [&'static str]);

    /// What puts text on the clipboard here, the best first.
    pub(super) fn writers(mac: bool, has: impl Fn(&str) -> bool) -> Vec<Program> {
        let mut programs: Vec<Program> = Vec::new();
        if mac {
            programs.push(("pbcopy", &[]));
        }
        if has("WAYLAND_DISPLAY") {
            // Asks the clipboard's history to leave it out. Older versions do not know the option, and fail.
            programs.push(("wl-copy", &["--sensitive"]));
            programs.push(("wl-copy", &[]));
        }
        if has("DISPLAY") {
            programs.push(("xclip", &["-selection", "clipboard"]));
            programs.push(("xsel", &["--clipboard", "--input"]));
        }
        programs
    }

    fn here() -> Vec<Program> {
        writers(cfg!(target_os = "macos"), |name| std::env::var_os(name).is_some_and(|v| !v.is_empty()))
    }

    pub fn put(text: &str) -> bool {
        here().iter().any(|(program, args)| pipe(program, args, text).unwrap_or(false))
    }

    pub fn clear() {
        here().iter().any(|(program, args)| match *program {
            "wl-copy" => pipe(program, &["--clear"], "").unwrap_or(false),
            "xsel" => pipe(program, &["--clipboard", "--clear"], "").unwrap_or(false),
            _ => pipe(program, args, "").unwrap_or(false),
        });
    }

    pub fn readers() -> Vec<Command> {
        [("pbpaste", &[][..]), ("wl-paste", &["-n"]), ("xclip", &["-selection", "clipboard", "-o"]), ("xsel", &["-b", "-o"])]
            .into_iter()
            .filter_map(|(program, args)| Some(command(system_program(program)?, args)))
            .collect()
    }

    fn pipe(program: &str, args: &[&str], text: &str) -> std::io::Result<bool> {
        let program = system_program(program).ok_or(std::io::ErrorKind::NotFound)?;
        let mut child = command(program, args).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
        let written = match child.stdin.take() {
            Some(mut input) => input.write_all(text.as_bytes()),
            None => Ok(()),
        };
        let status = child.wait()?;
        written?;
        Ok(status.success())
    }
}

/// With Windows' own functions: its clip.exe can't keep text out of the clipboard's history.
#[cfg(windows)]
#[allow(unsafe_code)]
mod system {
    use super::*;
    use crate::winapi::wide;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{GlobalFree, HWND};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, HWND_MESSAGE};

    const CF_UNICODETEXT: u32 = 13;

    /// Each of them, with a zero in it, keeps what is copied out of the clipboard's history or off
    /// your other devices (Microsoft: "Cloud Clipboard and Clipboard History Formats").
    pub(super) const LEAVE_OUT: [&str; 3] =
        ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"];

    /// The clipboard, open for us until dropped, and the unseen window it belongs to meanwhile.
    struct Open(HWND);

    impl Open {
        fn now() -> Option<Open> {
            let class = wide("STATIC");
            // SAFETY: the class name is NUL-terminated and outlives the call; a message-only
            // window of a class that Windows brings needs nothing else.
            let window = unsafe { CreateWindowExW(0, class.as_ptr(), null(), 0, 0, 0, 0, 0, HWND_MESSAGE, null_mut(), null_mut(), null()) };
            if window.is_null() {
                return None;
            }
            for _ in 0..20 {
                // SAFETY: the window is ours, made just now on this thread.
                if unsafe { OpenClipboard(window) } != 0 {
                    return Some(Open(window));
                }
                std::thread::sleep(Duration::from_millis(20)); // another program has it open
            }
            // SAFETY: as above; it is used no more.
            unsafe { DestroyWindow(window) };
            None
        }
    }

    impl Drop for Open {
        fn drop(&mut self) {
            // SAFETY: this thread opened the clipboard and made the window, and gives up each once.
            unsafe {
                CloseClipboard();
                DestroyWindow(self.0);
            }
        }
    }

    /// Give Windows a copy of `data` in `format`. The clipboard must be open.
    fn give(_open: &Open, format: u32, data: &[u16]) -> bool {
        // SAFETY: the block is as long as `data`, written only while it is locked, and freed
        // here unless Windows took it over, which SetClipboardData does when it succeeds.
        unsafe {
            let block = GlobalAlloc(GMEM_MOVEABLE, size_of_val(data));
            if block.is_null() {
                return false;
            }
            let to = GlobalLock(block).cast::<u16>();
            if !to.is_null() {
                std::ptr::copy_nonoverlapping(data.as_ptr(), to, data.len());
                GlobalUnlock(block);
                if !SetClipboardData(format, block).is_null() {
                    return true;
                }
            }
            GlobalFree(block);
            false
        }
    }

    pub fn put(text: &str) -> bool {
        let Some(open) = Open::now() else { return false };
        // SAFETY: the clipboard is open.
        if unsafe { EmptyClipboard() } == 0 {
            return false;
        }
        // The text last: it is there only if it is left out of the history.
        LEAVE_OUT.iter().all(|name| format(name).is_some_and(|format| give(&open, format, &[0, 0])))
            && give(&open, CF_UNICODETEXT, &Zeroizing::new(wide(text)))
    }

    pub(super) fn format(name: &str) -> Option<u32> {
        let name = wide(name);
        // SAFETY: a NUL-terminated name that outlives the call.
        let format = unsafe { RegisterClipboardFormatW(name.as_ptr()) };
        (format != 0).then_some(format)
    }

    pub fn clear() {
        if let Some(_open) = Open::now() {
            // SAFETY: the clipboard is open.
            unsafe { EmptyClipboard() };
        }
    }

    pub fn readers() -> Vec<Command> {
        use std::os::windows::process::CommandExt;
        let program = crate::install::system32().join("WindowsPowerShell").join("v1.0").join("powershell.exe");
        let mut shell = command(
            program,
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false; [Console]::Out.Write((Get-Clipboard -Raw))",
            ],
        );
        shell.creation_flags(crate::install::CREATE_NO_WINDOW);
        vec![shell]
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    #[test]
    fn a_code_is_marked_as_sensitive_where_that_is_known() {
        let on = |set: &'static [&str]| super::system::writers(false, |name| set.contains(&name));
        assert_eq!(on(&["WAYLAND_DISPLAY", "DISPLAY"])[0], ("wl-copy", &["--sensitive"][..]));
        assert_eq!(on(&["DISPLAY"])[0].0, "xclip");
        assert!(on(&[]).is_empty());
    }

    /// The real clipboard, so only on GitHub's machines.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    #[test]
    fn a_copy_stays_out_of_the_history_and_goes_again() {
        use super::*;
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            return;
        }
        let there = |name: &str| {
            let format = system::format(name).unwrap();
            // SAFETY: only asks whether the clipboard has a format.
            unsafe { windows_sys::Win32::System::DataExchange::IsClipboardFormatAvailable(format) != 0 }
        };
        assert!(system::put("chatty2.žalias"));
        assert!(system::LEAVE_OUT.iter().all(|name| there(name)));
        assert_eq!(*paste(), "chatty2.žalias");
        clear_if("something else");
        assert_eq!(*paste(), "chatty2.žalias", "what you copied since stays");
        clear_if("chatty2.žalias");
        assert_eq!(*paste(), "");
        assert!(!there(system::LEAVE_OUT[0]));
    }
}
