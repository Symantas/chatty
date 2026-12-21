//! The locked install: Chatty's program file where only an administrator can
//! change it (`chatty guard lock`).
//!
//! Chatty normally installs into a folder of yours, which any program running
//! as you can write to: malware there needs no memory tricks, it can replace
//! Chatty and wait for your passphrase. Locked, the program is in
//! `C:\Program Files\Chatty` (Windows) or `/opt/chatty` (Linux, macOS).
//!
//! Only the copying runs with administrator rights, in a second Chatty that
//! does nothing else: it is told the SHA-256 of the program you agreed to and
//! copies nothing but that. It takes no folder from the environment, which
//! other programs of yours can change.
//!
//! What it does not stop: a program of yours can still change what *leads* to
//! Chatty (your shortcuts, your PATH), and an administrator can change anything.
#![cfg_attr(windows, allow(unsafe_code))]

use crate::crypto::sha256;
use std::path::{Path, PathBuf};

/// Where the locked program is, or would be.
pub fn program() -> Option<PathBuf> {
    #[cfg(windows)]
    return Some(windows::program_files()?.join("Chatty").join("chatty.exe"));
    #[cfg(unix)]
    return Some(PathBuf::from("/opt/chatty/chatty"));
    #[cfg(not(any(windows, unix)))]
    None
}

/// The locked program, if there is one.
pub fn locked() -> Option<PathBuf> {
    program().filter(|p| p.is_file())
}

/// Whether this process runs the locked program.
pub fn running_locked() -> bool {
    let own = std::env::current_exe().and_then(|p| p.canonicalize());
    matches!((own, locked().map(|p| p.canonicalize())), (Ok(own), Some(Ok(locked))) if own == locked)
}

/// The SHA-256 of a program file, in hex.
pub fn hash(program: &Path) -> Result<String, String> {
    let bytes = std::fs::read(program).map_err(|e| format!("cannot read {}: {e}", program.display()))?;
    Ok(hex::encode(sha256(&bytes)))
}

/// Copy `source` to `target`, if it is still the program with this hash. Run as administrator.
pub fn put(source: &Path, target: &Path, hash: &str) -> Result<(), String> {
    let bytes = std::fs::read(source).map_err(|e| format!("cannot read {}: {e}", source.display()))?;
    if hex::encode(sha256(&bytes)) != hash {
        return Err(format!("{} changed since you agreed: nothing was copied", source.display()));
    }
    let folder = target.parent().ok_or("no folder to install to")?;
    #[cfg(unix)]
    only_root(folder.parent().ok_or("no folder to install to")?)?; // before anything is made there
    make_folder(folder).map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
    #[cfg(unix)]
    only_root(folder)?;
    // Windows (or an antivirus) can hold a program for a moment after it ends.
    let mut tries = if cfg!(windows) { 10 } else { 1 };
    let written = loop {
        tries -= 1;
        match crate::install::put(&bytes, folder, target) {
            Err(_) if tries > 0 => std::thread::sleep(std::time::Duration::from_millis(300)),
            result => break result,
        }
    };
    written.map_err(|e| format!("cannot write {}: {e}. If Chatty is open, close it and try again", target.display()))
}

#[cfg(unix)]
fn make_folder(folder: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if !folder.is_dir() {
        std::fs::DirBuilder::new().recursive(true).mode(0o755).create(folder)?;
        std::fs::set_permissions(folder, PermissionsExt::from_mode(0o755))?; // whatever the umask
    }
    Ok(())
}

/// Program Files hands its access list down: administrators write, everyone else reads.
#[cfg(not(unix))]
fn make_folder(folder: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(folder)
}

/// Refuse a path that someone other than root can change, at any level.
#[cfg(unix)]
pub fn only_root(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    for path in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(format!("{} can be changed by someone other than root", path.display()));
        }
    }
    Ok(())
}

/// Take the locked program away. Run as administrator.
pub fn remove(target: &Path) -> Result<(), String> {
    let folder = target.parent().ok_or("no folder")?;
    #[cfg(windows)]
    windows::remove(target, folder).map_err(|e| format!("cannot remove {}: {e}", target.display()))?;
    #[cfg(not(windows))]
    {
        std::fs::remove_file(target).map_err(|e| format!("cannot remove {}: {e}", target.display()))?;
        let _ = std::fs::remove_dir(folder); // kept if something else is in it
    }
    Ok(())
}

#[cfg(windows)]
pub use windows::{elevate, is_administrator};

#[cfg(windows)]
mod windows {
    use crate::winapi::{from_wide, wide, GetCurrentProcess, GetTokenInformation, OpenProcessToken, Owned, BOOL, HANDLE, TOKEN_QUERY};
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    #[repr(C)]
    struct Guid(u32, u16, u16, [u8; 8]);

    /// FOLDERID_ProgramFiles
    const PROGRAM_FILES: Guid = Guid(0x905e_63b6, 0xc1bf, 0x494e, [0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a]);

    /// SHELLEXECUTEINFOW
    #[repr(C)]
    struct Execute {
        size: u32,
        mask: u32,
        window: HANDLE,
        verb: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
        instance: HANDLE,
        id_list: *mut c_void,
        class: *const u16,
        class_key: HANDLE,
        hot_key: u32,
        icon: HANDLE,
        process: HANDLE,
    }

    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x40;
    const SEE_MASK_NOASYNC: u32 = 0x100;
    const SW_HIDE: i32 = 0;
    const INFINITE: u32 = u32::MAX;
    const TOKEN_ELEVATION: i32 = 20;
    const MOVEFILE_REPLACE_EXISTING: u32 = 1;
    const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 4;

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(folder: *const Guid, flags: u32, token: HANDLE, path: *mut *mut u16) -> i32;
        fn ShellExecuteExW(info: *mut Execute) -> BOOL;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(memory: *mut c_void);
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn WaitForSingleObject(handle: HANDLE, milliseconds: u32) -> u32;
        fn GetExitCodeProcess(process: HANDLE, code: *mut u32) -> BOOL;
        fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> BOOL;
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Asked of Windows, not of %ProgramFiles%, which your programs can set.
    pub fn program_files() -> Option<PathBuf> {
        let mut path: *mut u16 = std::ptr::null_mut();
        // SAFETY: on success Windows gives a NUL-terminated string, copied and then freed as it asks
        // (freeing null, after a failure, does nothing).
        unsafe {
            let found = SHGetKnownFolderPath(&PROGRAM_FILES, 0, 0, &mut path) >= 0 && !path.is_null();
            let result = found.then(|| {
                let length = (0..).take_while(|&i| *path.add(i) != 0).count();
                PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(path, length)))
            });
            CoTaskMemFree(path.cast());
            result
        }
    }

    /// Whether this process has administrator rights now (not merely could ask for them).
    pub fn is_administrator() -> bool {
        let (mut token, mut elevated, mut returned) = (0, 0u32, 0u32);
        // SAFETY: our own token, opened for query, read into a u32 (TOKEN_ELEVATION), then closed.
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let token = Owned(token);
            GetTokenInformation(token.0, TOKEN_ELEVATION, (&mut elevated as *mut u32).cast(), 4, &mut returned) != 0 && elevated != 0
        }
    }

    /// Run `program` as administrator, after Windows has asked you, and wait for
    /// it. `parameters` go into its command line as they are: no spaces in one.
    pub fn elevate(program: &Path, parameters: &str) -> Result<(), String> {
        let mut system = [0u16; 260];
        // SAFETY: the buffer is as long as it says.
        unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) };
        let (verb, file, parameters, directory) = (wide("runas"), wide_path(program), wide(parameters), wide(&from_wide(&system)));
        // SAFETY: plain old data; all zeros is a valid value.
        let mut info: Execute = unsafe { std::mem::zeroed() };
        info.size = std::mem::size_of::<Execute>() as u32;
        info.mask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.verb = verb.as_ptr();
        info.file = file.as_ptr();
        info.parameters = parameters.as_ptr();
        info.directory = directory.as_ptr();
        info.show = SW_HIDE;
        // SAFETY: the strings live until the call returns; the process handle is ours, and closed by Owned.
        unsafe {
            if ShellExecuteExW(&mut info) == 0 {
                return Err(format!("Windows did not give administrator rights: {}", std::io::Error::last_os_error()));
            }
            let process = Owned(info.process);
            let mut code = 1;
            WaitForSingleObject(process.0, INFINITE);
            if process.0 == 0 || GetExitCodeProcess(process.0, &mut code) == 0 || code != 0 {
                return Err("the part that runs as administrator failed. Close every other Chatty window and try again".into());
            }
        }
        Ok(())
    }

    /// The locked program is the one running, which Windows does not delete: it
    /// is renamed now, and deleted when the computer next starts.
    pub fn remove(target: &Path, folder: &Path) -> std::io::Result<()> {
        let aside = folder.join("removed.exe");
        let (from, to, folder) = (wide_path(target), wide_path(&aside), wide_path(folder));
        // SAFETY: NUL-terminated paths; a null target means delete.
        unsafe {
            if MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            MoveFileExW(to.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
            MoveFileExW(folder.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_changed_since_you_agreed_is_not_copied() {
        let dir = tempfile::tempdir().unwrap();
        let (source, target) = (dir.path().join("chatty"), dir.path().join("locked").join("chatty"));
        std::fs::write(&source, "the program").unwrap();
        let agreed = hash(&source).unwrap();
        std::fs::write(&source, "malware").unwrap();
        assert!(put(&source, &target, &agreed).unwrap_err().contains("changed since you agreed"));
        assert!(!target.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_others_can_write_to_is_refused() {
        assert!(only_root(Path::new("/tmp")).is_err());
        assert!(only_root(Path::new("/")).is_ok());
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
