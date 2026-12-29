// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The locked install: Chatty's program file where only an administrator can
//! change it (`chatty guard lock`).
//!
//! Chatty normally installs into a folder of yours, which any program running
//! as you can write to: malware there needs no memory tricks, it can replace
//! Chatty and wait for your passphrase. Locked, the program is in
//! `C:\Program Files\Chatty` (Windows) or `/usr/local/bin` (other systems).
//!
//! A program that others can change is never run as administrator, not even to
//! copy itself: it could be replaced while you type your password. The system's
//! own tools do the copying. They get the program from the Chatty you agreed
//! with, not from its file, and check the SHA-256 of the copy before it takes
//! its place or runs.
//!
//! On Linux nobody but root can read it either (`sums`): the system then closes Chatty to your other
//! programs from its first instruction.
//!
//! What it does not stop: a program of yours can still change what *leads* to
//! Chatty (your shortcuts, your PATH), and an administrator can change anything.
#![cfg_attr(windows, allow(unsafe_code))]

use std::path::{Path, PathBuf};

/// Where the locked program is, or would be. Never asked of the environment,
/// which your other programs can change.
pub fn program() -> Option<PathBuf> {
    #[cfg(windows)]
    return Some(windows::program_files()?.join("Chatty").join("chatty.exe"));
    #[cfg(not(windows))]
    Some(PathBuf::from("/usr/local/bin/chatty"))
}

#[cfg(target_os = "linux")]
pub mod sums;

/// Whether `program` is closed to your other programs from the moment it starts: nobody but root can read it.
/// (True where the system knows no such thing: there is nothing more to do.)
pub fn closed(program: &Path) -> bool {
    #[cfg(target_os = "linux")]
    return sums::check(program).is_ok();
    #[cfg(not(target_os = "linux"))]
    {
        let _ = program;
        true
    }
}

/// As root, in the program itself where it is installed: see [`closed`].
pub fn close(program: &Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    sums::close(program, &crate::integrity::own_code())
        .map_err(|e| format!("cannot make {} readable by root only: {e}", program.display()))?;
    let _ = program;
    Ok(())
}

/// Whether the installed `program` is these bytes: by what root wrote down about it, if it can't be read.
pub fn holds(program: &Path, bytes: &[u8]) -> bool {
    match std::fs::read(program) {
        Ok(now) => now == bytes,
        #[cfg(target_os = "linux")]
        Err(_) => sums::Sums::of(program).is_ok_and(|sums| sums.is(bytes)),
        #[cfg(not(target_os = "linux"))]
        Err(_) => false,
    }
}

/// The locked program, if there is one.
pub fn locked() -> Option<PathBuf> {
    program().filter(|p| p.is_file() && matches!(changeable_by_others(p), Ok(None)))
}

/// Whether this process runs the locked program.
pub fn running_locked() -> bool {
    let own = std::env::current_exe().and_then(|p| p.canonicalize());
    matches!((own, locked().map(|p| p.canonicalize())), (Ok(own), Some(Ok(locked))) if own == locked)
}

/// The file or folder, or one that it is in, that lets someone other than root
/// change what is at `path`. (On Windows nothing is looked at: `program` is in
/// a folder that only administrators can change.)
pub fn changeable_by_others(path: &Path) -> std::io::Result<Option<PathBuf>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        for path in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
            let meta = std::fs::metadata(path).map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
            if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return Ok(Some(path.to_owned()));
            }
        }
    }
    let _ = path;
    Ok(None)
}

/// The system's program `name`: the first on your PATH that only root can change. Any other could be there to
/// get what Chatty would give it.
#[cfg(unix)]
pub fn system_program(name: &str) -> Option<PathBuf> {
    let safe = |file: &Path| matches!(changeable_by_others(file), Ok(None));
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|folder| folder.join(name))
        .find(|file| file.is_absolute() && file.is_file() && safe(file) && file.canonicalize().is_ok_and(|real| safe(&real)))
}

#[cfg(windows)]
pub use windows::{put, remove, remove_as_administrator};

#[cfg(windows)]
mod windows {
    use crate::winapi::{system32, wide, GetCurrentProcess, GetTokenInformation, OpenProcessToken, Owned, TOKEN_QUERY};
    use std::ffi::OsString;
    use std::io::Write;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr::null_mut;
    use windows_sys::core::w;
    use windows_sys::Win32::Security::{TokenElevation, TOKEN_ELEVATION};
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
    };
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_CLASSKEY, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    /// As Windows keeps it for all users, where only an administrator can change it. Not from %ProgramFiles%, which your
    /// programs can set, and not by the shell's function for it: that needs the part of Windows that draws windows.
    pub fn program_files() -> Option<PathBuf> {
        let mut path = [0u16; 1024];
        let mut size = size_of_val(&path) as u32;
        let (key, value) = (w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion"), w!("ProgramFilesDir"));
        let only = RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY; // a text, and as 64-bit programs see it
                                                          // SAFETY: names that end with a zero, and at most `size` bytes are written, the length of the buffer.
        let error = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key, value, only, null_mut(), path.as_mut_ptr().cast(), &mut size) };
        let end = path.iter().position(|&c| c == 0).filter(|_| error == 0)?;
        Some(PathBuf::from(OsString::from_wide(&path[..end]))).filter(|path| path.is_absolute())
    }

    fn system() -> Result<PathBuf, String> {
        system32().ok_or_else(|| "Windows does not say where its own programs are".into())
    }

    /// Whether this process has administrator rights now (not merely could ask for them).
    fn is_administrator() -> bool {
        let (mut token, mut elevation, mut returned) = (null_mut(), TOKEN_ELEVATION { TokenIsElevated: 0 }, 0);
        let size = size_of::<TOKEN_ELEVATION>() as u32;
        // SAFETY: our own token, opened for query, read into a TOKEN_ELEVATION, then closed.
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let token = Owned(token);
            GetTokenInformation(token.0, TokenElevation, (&mut elevation as *mut TOKEN_ELEVATION).cast(), size, &mut returned) != 0
                && elevation.TokenIsElevated != 0
        }
    }

    /// Run `program` as administrator, after Windows has asked you, and wait for
    /// its exit code. `parameters` go into its command line as they are.
    fn as_administrator(program: &Path, parameters: &str) -> Result<i32, String> {
        let system = system()?;
        if is_administrator() {
            let status =
                crate::hardening::spawn(Command::new(program).raw_arg(parameters).current_dir(system)).and_then(|mut it| it.wait());
            return Ok(status.map_err(|e| format!("cannot start {}: {e}", program.display()))?.code().unwrap_or(1));
        }
        println!("This needs administrator rights; Windows asks you now.");
        ask_windows(program, parameters, &system)
    }

    /// What Windows does with a program, by the settings of this computer. Windows
    /// would look at yours first, which any program of yours can change: to
    /// have something else started in place of what you were asked about.
    struct Programs(HKEY);

    impl Programs {
        fn of_this_computer() -> Result<Programs, String> {
            let (name, mut key) = (wide(r"SOFTWARE\Classes\exefile"), null_mut());
            // SAFETY: a NUL-terminated name in, a key out, which `drop` closes.
            match unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, name.as_ptr(), 0, KEY_READ, &mut key) } {
                0 => Ok(Programs(key)),
                error => Err(format!("cannot ask for administrator rights: {}", std::io::Error::from_raw_os_error(error as i32))),
            }
        }
    }

    impl Drop for Programs {
        fn drop(&mut self) {
            // SAFETY: our own key, closed once.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn ask_windows(program: &Path, parameters: &str, system: &Path) -> Result<i32, String> {
        let programs = Programs::of_this_computer()?;
        let asking = crate::integrity::asking_windows();
        let (verb, file, parameters, directory) = (wide("runas"), wide_path(program), wide(parameters), wide_path(system));
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_CLASSKEY,
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            lpParameters: parameters.as_ptr(),
            lpDirectory: directory.as_ptr(),
            nShow: SW_HIDE,
            hkeyClass: programs.0,
            ..Default::default()
        };
        let refused = |why: std::io::Error| format!("Windows did not give administrator rights: {why}");
        crate::hardening::windows::while_starting(|| {
            // SAFETY: the strings and the key live until the call returns.
            if unsafe { ShellExecuteExW(&mut info) } == 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        })
        .and_then(|started| started)
        .map_err(refused)?;
        drop(asking);
        // SAFETY: the process handle is ours, and closed by Owned.
        unsafe {
            let process = Owned(info.hProcess);
            let mut code = 1;
            if !process.is_open() || WaitForSingleObject(process.0, INFINITE) != 0 || GetExitCodeProcess(process.0, &mut code) == 0 {
                return Err("cannot tell whether the part that runs as administrator worked".into());
            }
            Ok(code as i32)
        }
    }

    /// What a program that still runs is renamed to.
    const ASIDE: &str = "removed.exe";

    const NOT_COPIED: i32 = 3;
    const NOT_THE_PROGRAM: i32 = 4;
    const NOT_REPLACED: i32 = 5;

    /// What cmd.exe is told, to put `source` at `target` if its SHA-256 is
    /// `hash`: it is copied first into a folder next to `target` that only
    /// administrators can even read, and checked there, so that nobody sees what was
    /// at `source` if it is not the program. No setting of yours counts: cmd runs
    /// nothing from the registry (/d), and every program has its full path.
    fn copy_script(system: &Path, source: &Path, target: &Path, hash: &str) -> Result<String, String> {
        let folder = target.parent().ok_or("no folder to install to")?;
        // Within quotes, cmd would still put variables in place of %NAMES%.
        let text = |path: &Path| match path.to_str() {
            Some(text) if !text.contains(['%', '"']) => Ok(text.to_owned()),
            _ => Err(format!("Chatty cannot be copied by way of a folder with this name: {}", path.display())),
        };
        let (system, source, folder, target) = (text(system)?, text(source)?, text(folder)?, text(target)?);
        let (checked, new, aside) = (format!("{folder}\\check"), format!("{folder}\\new.exe"), format!("{folder}\\{ASIDE}"));
        let (copy, sum) = (format!("{checked}\\new.exe"), format!("{checked}\\new.txt"));
        let clean = format!(r#"rmdir /s /q "{checked}""#);
        let steps = [
            format!(r#"mkdir "{folder}" 2>nul"#),
            format!("{clean} 2>nul"),          // left by one that was stopped half-way
            format!(r#"del "{aside}" 2>nul"#), // the one before the last, if nothing runs it any more
            format!(r#"mkdir "{checked}" || exit {NOT_COPIED}"#),
            // Only for administrators and Windows itself, by the numbers of these groups: their names depend on the language.
            format!(
                r#""{system}\icacls.exe" "{checked}" /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" >nul || ({clean} & exit {NOT_COPIED})"#
            ),
            format!(r#"copy /b /y "{source}" "{copy}" >nul || ({clean} & exit {NOT_COPIED})"#),
            format!(r#""{system}\certutil.exe" -hashfile "{copy}" SHA256 >"{sum}""#),
            // (Given its name, findstr would not find a file with letters like Š in its path.)
            format!(r#""{system}\findstr.exe" /i /x /c:"{hash}" <"{sum}" >nul || ({clean} & exit {NOT_THE_PROGRAM})"#),
            // Copied, not moved: so that everyone may run it, as anything in `folder`.
            format!(r#"copy /b /y "{copy}" "{new}" >nul || ({clean} & del "{new}" & exit {NOT_COPIED})"#),
            clean,
            // Windows (or an antivirus) can hold a program for a moment after it ends: try again after two seconds.
            // One that runs, as while it upgrades itself, can't be replaced, but it can be renamed.
            format!(
                r#"move /y "{new}" "{target}" >nul || ("{system}\ping.exe" -n 3 127.0.0.1 >nul & move /y "{new}" "{target}" >nul) || (move /y "{target}" "{aside}" >nul && (move /y "{new}" "{target}" >nul || (move /y "{aside}" "{target}" >nul & del "{new}" & exit {NOT_REPLACED}))) || (del "{new}" & exit {NOT_REPLACED})"#
            ),
            "exit 0".into(),
        ];
        Ok(format!(r#"/d /e:on /v:off /s /c "{}""#, steps.join(" & ")))
    }

    /// Put these bytes at `target`, as administrator.
    pub fn put(bytes: &[u8], target: &Path) -> Result<(), String> {
        put_by(bytes, target, as_administrator)
    }

    fn put_by(bytes: &[u8], target: &Path, run: impl Fn(&Path, &str) -> Result<i32, String>) -> Result<(), String> {
        // A file that only passes them on: it has not the mark of a download, which a copy would keep.
        let cannot = |e: std::io::Error| format!("cannot copy Chatty: {e}");
        let mut file = tempfile::Builder::new().prefix("chatty-").suffix(".tmp").tempfile().map_err(cannot)?;
        file.write_all(bytes).and_then(|()| file.as_file().sync_all()).map_err(cannot)?;
        let source = file.into_temp_path();
        let system = system()?;
        let script = copy_script(&system, &source, target, &hex::encode(crate::crypto::sha256(bytes)))?;
        match run(&system.join("cmd.exe"), &script)? {
            0 => Ok(()),
            NOT_THE_PROGRAM => Err("another program changed the copy of Chatty on the way: it was thrown away, and nothing changed".into()),
            NOT_REPLACED => Err(format!("cannot replace {}. If Chatty is open, close it and try again", target.display())),
            code => Err(format!("cannot copy Chatty to {} (error {code})", target.display())),
        }
    }

    /// Have the locked program take itself away, as administrator: no one else can change that one.
    pub fn remove_as_administrator(target: &Path) -> Result<(), String> {
        match as_administrator(target, "--as-administrator unlock")? {
            0 => Ok(()),
            _ => Err(format!("cannot remove {}. Close every other Chatty window and try again", target.display())),
        }
    }

    /// The administrator's part of that. The program is running, so Windows does not
    /// delete it: it is renamed now, and deleted when the computer next starts.
    pub fn remove(target: &Path) -> Result<(), String> {
        let folder = target.parent().ok_or("no folder")?;
        let aside = folder.join(ASIDE);
        let (from, to, folder) = (wide_path(target), wide_path(&aside), wide_path(folder));
        // SAFETY: NUL-terminated paths; a null target means delete.
        unsafe {
            if MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING) == 0 {
                return Err(format!("cannot remove {}: {}", target.display(), std::io::Error::last_os_error()));
            }
            MoveFileExW(to.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
            MoveFileExW(folder.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_folder_for_programs_is_the_one_that_windows_names() {
            use windows_sys::Win32::System::Com::CoTaskMemFree;
            use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};
            let mut path = null_mut();
            // SAFETY: Windows gives a text that ends with a zero, copied and then freed as it asks.
            let named = unsafe {
                assert!(SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut path) >= 0 && !path.is_null());
                let length = (0..).take_while(|&at| *path.add(at) != 0).count();
                let named = OsString::from_wide(std::slice::from_raw_parts(path, length));
                CoTaskMemFree(path.cast());
                named
            };
            assert_eq!(program_files(), Some(PathBuf::from(named)));
        }

        fn run(program: &Path, parameters: &str) -> Result<i32, String> {
            Ok(Command::new(program).raw_arg(parameters).status().unwrap().code().unwrap())
        }

        fn files(folder: &Path) -> Vec<OsString> {
            std::fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().file_name()).collect()
        }

        #[test]
        fn windows_own_tools_put_the_program_in_its_place() {
            if !is_administrator() {
                eprintln!("skipped: only an administrator can read the copy");
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            for folder in ["Program Files", "Šarūnas & (co) ^ !x!"] {
                let target = dir.path().join(folder).join("Chatty").join("chatty.exe");
                for program in [&b"MZ\x00\x1a\xff the first\r\n"[..], b"MZ the second"] {
                    assert_eq!(put_by(program, &target, run), Ok(()), "{}", target.display());
                    assert_eq!(std::fs::read(&target).unwrap(), program);
                    assert_eq!(files(target.parent().unwrap()), ["chatty.exe"], "no leftovers");
                }
            }
        }

        /// `chatty guard lock` protects itself before it asks: Windows must still be able to ask for
        /// administrator rights then, and what it loads for that must not look like an attack.
        #[test]
        fn a_protected_chatty_can_still_ask_for_administrator_rights() {
            if !is_administrator() {
                eprintln!("skipped: Windows would ask you");
                return;
            }
            if std::env::var_os("CHATTY_LOCKDOWN_CHILD").is_none() {
                let name = "lockdown::windows::tests::a_protected_chatty_can_still_ask_for_administrator_rights";
                let mut child = Command::new(std::env::current_exe().unwrap());
                child.args(["--exact", name, "--nocapture", "--test-threads=1"]).env("CHATTY_LOCKDOWN_CHILD", "1");
                assert!(child.status().unwrap().success());
                return;
            }
            crate::integrity::watch_others(false);
            crate::hardening::harden_process();
            let system = system().unwrap();
            assert_eq!(ask_windows(&system.join("cmd.exe"), "/d /c exit 7", &system), Ok(7));
            crate::hardening::protect_threads();
            assert_eq!(crate::integrity::check_now(), Ok(()));
        }

        /// Your own settings may say what "run as administrator" starts: they do not count.
        #[test]
        fn windows_asks_about_the_program_it_was_given() {
            if !is_administrator() || std::env::var_os("CI").is_none() {
                eprintln!("skipped: this changes your settings for a moment, and Windows would ask you");
                return;
            }
            let system = system().unwrap();
            let reg = |args: &[&str]| Command::new(system.join("reg.exe")).args(args).status().unwrap().success();
            const KEY: &str = r"HKCU\Software\Classes\exefile\shell\runas\command";
            let other = format!(r"{}\cmd.exe /d /c exit 9", system.display());
            assert!(reg(&["add", KEY, "/ve", "/d", &other, "/f"]));
            let code = ask_windows(&system.join("cmd.exe"), "/d /c exit 7", &system);
            assert!(reg(&["delete", r"HKCU\Software\Classes\exefile", "/f"]));
            assert_eq!(code, Ok(7));
        }

        #[test]
        fn a_program_changed_on_the_way_is_thrown_away() {
            if !is_administrator() {
                eprintln!("skipped: only an administrator can read the copy");
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("Chatty").join("chatty.exe");
            let (source, system) = (dir.path().join("source"), system().unwrap());
            std::fs::write(&source, "malware").unwrap();
            let agreed = hex::encode(crate::crypto::sha256(b"the program"));
            for before in [&[][..], &["chatty.exe"]] {
                let script = copy_script(&system, &source, &target, &agreed).unwrap();
                assert_eq!(run(&system.join("cmd.exe"), &script), Ok(NOT_THE_PROGRAM));
                assert_eq!(files(target.parent().unwrap()), before, "nothing changed");
                std::fs::write(&target, "the old one").unwrap();
            }
            assert!(copy_script(&system, Path::new("C:\\%PATH%\\chatty.exe"), &target, &agreed).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_folder_that_others_can_write_to_is_noticed() {
        assert_eq!(changeable_by_others(Path::new("/")).unwrap(), None);
        let dir = tempfile::tempdir().unwrap(); // in /tmp, which everyone can write to
        assert!(changeable_by_others(dir.path()).unwrap().is_some());
        assert!(changeable_by_others(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn the_locked_program_is_outside_your_own_folders() {
        let program = program().unwrap();
        assert!(program.is_absolute());
        if let Some(place) = crate::install::Place::here() {
            assert!(!program.starts_with(place.program.parent().unwrap()));
        }
        assert!(!running_locked());
    }
}
