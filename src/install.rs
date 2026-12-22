// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Chatty installs itself: a copy of the running program where your programs
//! live, and an entry in the Start menu (Windows) or the applications menu
//! (Linux). Only for you, in the same folders as `install.ps1` and `install.sh`
//! use, so no administrator rights are needed. And the clipboard, for invite codes.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

/// Programs Chatty starts on Windows flash no window of their own.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Where an installed Chatty is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub program: PathBuf,
    /// Its entry in the menu.
    pub entry: PathBuf,
}

impl Place {
    /// For the person running this; None if the system does not say where.
    pub fn here() -> Option<Place> {
        Self::of(|name| std::env::var_os(name).filter(|v| !v.is_empty()))
    }

    fn of(var: impl Fn(&str) -> Option<OsString>) -> Option<Place> {
        let folder = |name: &str| var(name).map(PathBuf::from);
        if cfg!(windows) {
            Some(Place {
                program: folder("LOCALAPPDATA")?.join("chatty").join("bin").join("chatty.exe"),
                entry: folder("APPDATA")?.join("Microsoft").join("Windows").join("Start Menu").join("Programs").join("Chatty.lnk"),
            })
        } else {
            let home = folder("HOME")?;
            let data = folder("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local").join("share"));
            Some(Place { program: home.join(".local").join("bin").join("chatty"), entry: data.join("applications").join("chatty.desktop") })
        }
    }

    /// Put `source` there, and make the menu entry.
    pub fn install(&self, source: &Path) -> Result<(), String> {
        let folder = self.program.parent().ok_or("no folder to install to")?;
        std::fs::create_dir_all(folder).map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
        if !same_file(source, &self.program) {
            std::fs::read(source)
                .and_then(|bytes| put(&bytes, folder, &self.program))
                .map_err(|e| format!("cannot write {}: {e}. If another Chatty is open, close it and try again", self.program.display()))?;
        }
        self.add_entry()
    }

    /// Make what starts Chatty start the locked program (see `lockdown`)
    /// instead of this one: the menu entry, and what a terminal finds.
    pub fn lead_to(&self, locked: &Path) -> Result<(), String> {
        let folder = self.program.parent().ok_or("no folder to install to")?;
        // On Windows the old copy stays (it may be the one running), but nothing starts it any more.
        if cfg!(unix) {
            std::fs::create_dir_all(folder)
                .and_then(|()| lead_to(&self.program, locked))
                .map_err(|e| format!("cannot replace {}: {e}", self.program.display()))?;
        }
        Place { program: locked.to_path_buf(), entry: self.entry.clone() }.add_entry_instead_of(Some(folder))
    }

    /// Undo `lead_to`: this program again, copied from the locked one.
    pub fn lead_back(&self, locked: &Path) -> Result<(), String> {
        let folder = self.program.parent().ok_or("no folder to install to")?;
        std::fs::read(locked)
            .and_then(|bytes| {
                std::fs::create_dir_all(folder)?;
                put(&bytes, folder, &self.program)
            })
            .map_err(|e| format!("cannot write {}: {e}", self.program.display()))?;
        self.add_entry_instead_of(locked.parent())
    }

    fn add_entry(&self) -> Result<(), String> {
        self.add_entry_instead_of(None)
    }

    /// Add the menu entry, and on Windows the program's folder to your PATH, in place of the folder `old`.
    #[cfg(windows)]
    fn add_entry_instead_of(&self, old: Option<&Path>) -> Result<(), String> {
        use std::os::windows::process::CommandExt;
        // The paths go in as variables, never as part of the script.
        const SCRIPT: &str = "$ErrorActionPreference = 'Stop'
$link = (New-Object -ComObject WScript.Shell).CreateShortcut($env:CHATTY_ENTRY)
$link.TargetPath = $env:CHATTY_PROGRAM
$link.Description = 'Private chat for you and a few friends'
$link.Save()
$bin = Split-Path $env:CHATTY_PROGRAM
$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
$path = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
$all = @($path -split ';' | Where-Object { $_ })
$entries = @($all | Where-Object { -not $env:CHATTY_OLD_BIN -or [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\\') -ne $env:CHATTY_OLD_BIN })
if ($entries.Count -ne $all.Count -or -not ($entries | Where-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\\') -eq $bin })) {
    $key.SetValue('Path', (($entries + $bin) -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
    [Environment]::SetEnvironmentVariable('CHATTY_PATH_CHANGED', '1', 'User')
    [Environment]::SetEnvironmentVariable('CHATTY_PATH_CHANGED', $null, 'User')
}
$key.Close()";
        if let Some(folder) = self.entry.parent() {
            std::fs::create_dir_all(folder).map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
        }
        let output = Command::new(system32().join("WindowsPowerShell").join("v1.0").join("powershell.exe"))
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", SCRIPT])
            .env("CHATTY_ENTRY", &self.entry)
            .env("CHATTY_PROGRAM", &self.program)
            .env("CHATTY_OLD_BIN", old.unwrap_or(Path::new("")))
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot start PowerShell to add Chatty to the Start menu: {e}"))?;
        if output.status.success() && self.entry.exists() {
            return Ok(());
        }
        let why = crate::protocol::printable(String::from_utf8_lossy(&output.stderr).trim(), 200);
        Err(format!("could not add Chatty to the Start menu: {why}"))
    }

    #[cfg(not(windows))]
    fn add_entry_instead_of(&self, _old: Option<&Path>) -> Result<(), String> {
        if cfg!(target_os = "macos") {
            return Ok(()); // no such menu
        }
        let program = self.program.to_str().ok_or("the name of your home folder is not readable text")?;
        let write = || -> std::io::Result<()> {
            if let Some(folder) = self.entry.parent() {
                std::fs::create_dir_all(folder)?;
            }
            std::fs::write(&self.entry, desktop_entry(program))
        };
        write().map_err(|e| format!("cannot write {}: {e}", self.entry.display()))
    }
}

/// Write the program into `folder`, then move it into place in one step. Only
/// its contents: a copy made by Windows would also carry over the mark of a
/// download, and you have agreed to run this program already.
fn put(bytes: &[u8], folder: &Path, target: &Path) -> std::io::Result<()> {
    let mut new = tempfile::Builder::new().prefix(".chatty-").tempfile_in(folder)?;
    new.write_all(bytes)?;
    new.as_file().sync_all()?;
    #[cfg(unix)]
    std::fs::set_permissions(new.path(), std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    new.persist(target).map_err(|e| e.error)?;
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> bool {
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// The menu entry, by the freedesktop.org rules: in Exec, the path is quoted
/// twice (for the command, then for the file).
#[cfg_attr(windows, allow(dead_code))]
fn desktop_entry(program: &str) -> String {
    let mut quoted = String::new();
    for c in program.chars() {
        match c {
            '\\' => quoted.push_str("\\\\\\\\"),
            '"' | '`' | '$' => {
                quoted.push_str("\\\\");
                quoted.push(c);
            }
            '%' => quoted.push_str("%%"),
            '\n' => {}
            _ => quoted.push(c),
        }
    }
    format!(
        "[Desktop Entry]\nType=Application\nName=Chatty\nComment=Private chat for you and a few friends\n\
         Exec=\"{quoted}\"\nTerminal=true\nCategories=Network;InstantMessaging;\n"
    )
}

/// Where Chatty keeps what is not secret and can be made again; None if the system does not say where.
pub fn data() -> Option<PathBuf> {
    let place = Place::here()?;
    if cfg!(windows) {
        return Some(place.program.parent()?.parent()?.to_path_buf());
    }
    Some(place.entry.parent()?.parent()?.join("chatty"))
}

/// Whether the running program is installed: it is in its place, or in a folder on your PATH.
pub fn installed() -> bool {
    let Ok(program) = std::env::current_exe() else { return true };
    if crate::lockdown::running_locked() || Place::here().is_some_and(|place| same_file(&program, &place.program)) {
        return true;
    }
    let folder = program.canonicalize().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    let path = std::env::var_os("PATH").unwrap_or_default();
    folder.is_some_and(|folder| std::env::split_paths(&path).any(|p| p.canonicalize().is_ok_and(|p| p == folder)))
}

/// The running program was copied to `copy`, for everyone's use: if it is the
/// one installed for you, make that name lead to the copy. False if it is not.
pub fn moved_to(copy: &Path) -> Result<bool, String> {
    let program = std::env::current_exe().map_err(|e| format!("cannot find the running program: {e}"))?;
    match Place::here() {
        Some(place) if same_file(&program, &place.program) => {
            lead_to(&place.program, copy).map_err(|e| format!("cannot replace {}: {e}", place.program.display()))?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Make `name` a link to `target`, in one step.
fn lead_to(name: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let folder = name.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
        // A link made in a folder of its own cannot be there already, then moved over `name`.
        let made = tempfile::Builder::new().prefix(".chatty-").tempdir_in(folder)?;
        let link = made.path().join("chatty");
        std::os::unix::fs::symlink(target, &link)?;
        std::fs::rename(link, name)
    }
    #[cfg(not(unix))]
    {
        let _ = (name, target);
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

/// Install the running program.
pub fn install() -> Result<(), String> {
    let program = std::env::current_exe().map_err(|e| format!("cannot find the running program: {e}"))?;
    Place::here().ok_or("this system does not say where your programs go")?.install(&program)
}

#[cfg(windows)]
pub(crate) fn system32() -> PathBuf {
    PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into())).join("System32")
}

/// Put `text` on the clipboard with the system's own program for it; false if that did not work.
pub fn copy(text: &str) -> bool {
    #[cfg(windows)]
    let programs = [(system32().join("clip.exe").into_os_string(), &[][..])];
    #[cfg(not(windows))]
    let programs: Vec<(OsString, &[&str])> = {
        let has = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
        let mut programs: Vec<(OsString, &[&str])> = Vec::new();
        if cfg!(target_os = "macos") {
            programs.push(("pbcopy".into(), &[]));
        }
        if has("WAYLAND_DISPLAY") {
            programs.push(("wl-copy".into(), &[]));
        }
        if has("DISPLAY") {
            programs.push(("xclip".into(), &["-selection", "clipboard"]));
            programs.push(("xsel".into(), &["--clipboard", "--input"]));
        }
        programs
    };
    programs.iter().any(|(program, args)| pipe(program, args, text).unwrap_or(false))
}

/// What text is on the clipboard, or nothing. (Pasting with the terminal's own keys does not come here.)
pub fn paste() -> Zeroizing<String> {
    #[cfg(windows)]
    let programs = {
        use std::os::windows::process::CommandExt;
        let mut shell = Command::new(system32().join("WindowsPowerShell").join("v1.0").join("powershell.exe"));
        shell.creation_flags(CREATE_NO_WINDOW).args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false; [Console]::Out.Write((Get-Clipboard -Raw))",
        ]);
        [shell]
    };
    #[cfg(not(windows))]
    let programs = [("pbpaste", &[][..]), ("wl-paste", &["-n"]), ("xclip", &["-selection", "clipboard", "-o"]), ("xsel", &["-b", "-o"])]
        .map(|(program, args)| {
            let mut command = Command::new(program);
            command.args(args);
            command
        });
    for mut program in programs {
        if let Ok(output) = program.stdin(Stdio::null()).stderr(Stdio::null()).output() {
            let bytes = Zeroizing::new(output.stdout);
            if output.status.success() {
                return Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());
            }
        }
    }
    Zeroizing::default()
}

fn pipe(program: &OsString, args: &[&str], text: &str) -> std::io::Result<bool> {
    let mut child = Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    let written = match child.stdin.take() {
        Some(mut input) => input.write_all(text.as_bytes()),
        None => Ok(()),
    };
    let status = child.wait()?;
    written?;
    Ok(status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_goes_where_the_installers_put_it() {
        let place = Place::of(|name| Some(format!("/{name}").into())).unwrap();
        if cfg!(windows) {
            assert!(place.program.ends_with("chatty/bin/chatty.exe") && place.program.starts_with("/LOCALAPPDATA"));
            assert!(place.entry.ends_with("Start Menu/Programs/Chatty.lnk"));
        } else {
            assert_eq!(place.program, Path::new("/HOME/.local/bin/chatty"));
            assert_eq!(place.entry, Path::new("/XDG_DATA_HOME/applications/chatty.desktop"));
        }
        assert_eq!(Place::of(|_| None), None);
    }

    #[test]
    fn a_menu_entry_keeps_an_odd_path_in_one_piece() {
        let entry = desktop_entry("/home/Šarūnas K/50%/$x/chatty");
        assert!(entry.contains("Exec=\"/home/Šarūnas K/50%%/\\\\$x/chatty\"\n"), "{entry}");
        assert!(entry.contains("Terminal=true\n"));
    }

    #[cfg(unix)]
    #[test]
    fn installing_twice_replaces_the_program_and_keeps_it_runnable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let place = Place { program: dir.path().join("bin/chatty"), entry: dir.path().join("menu/chatty.desktop") };
        let source = dir.path().join("download");
        for version in ["one", "two"] {
            std::fs::write(&source, version).unwrap();
            place.install(&source).unwrap();
            assert_eq!(std::fs::read_to_string(&place.program).unwrap(), version);
        }
        assert_eq!(std::fs::metadata(&place.program).unwrap().permissions().mode() & 0o777, 0o755);
        assert!(cfg!(target_os = "macos") || place.entry.exists());
        // from its own place there is nothing to copy
        place.install(&place.program).unwrap();
        assert_eq!(std::fs::read_to_string(&place.program).unwrap(), "two");
        assert_eq!(std::fs::read_dir(dir.path().join("bin")).unwrap().count(), 1, "no leftovers");
    }

    /// The real thing on Windows, in folders of the test's own. It adds one
    /// folder to the user's PATH and takes it off again, so it runs only on
    /// GitHub's machines.
    #[cfg(windows)]
    #[test]
    fn the_start_menu_entry_points_to_the_program() {
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let place = Place { program: dir.path().join("Šarūnas K").join("chatty.exe"), entry: dir.path().join("menu").join("Chatty.lnk") };
        let source = dir.path().join("download.exe");
        std::fs::write(&source, "program").unwrap();
        place.install(&source).unwrap();
        assert!(place.program.exists() && place.entry.exists());
        let undo = "$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true);
            $p = @($k.GetValue('Path', '', 'DoNotExpandEnvironmentNames') -split ';');
            if ($p -notcontains $env:BIN) { exit 3 };
            $k.SetValue('Path', (($p | Where-Object { $_ -ne $env:BIN }) -join ';'), 'ExpandString')";
        let status =
            Command::new("powershell").args(["-NoProfile", "-Command", undo]).env("BIN", place.program.parent().unwrap()).status().unwrap();
        assert!(status.success(), "the program's folder is on the PATH");
    }
}
