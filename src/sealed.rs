// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Programs started from a sealed copy in memory that nobody may read (Linux).
//!
//! Linux closes a process to your other programs from its first instruction if the file it
//! was started from may not be read, only run. No file in your own folders can stay that way:
//! any program of yours can change what is allowed with it, or put another in its place. A copy
//! in memory has no name, so only those who hold it open can reach it: Chatty and the program
//! itself, which are both closed. It is sealed too: from then on nobody can change it.
//!
//! What the kernel was asked for is not taken on trust: [`look`] tries afterwards to read the
//! program that was started, in the ways another program of yours would.

use std::fs::{File, Permissions};
use std::io::{self, ErrorKind, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

const SEALS: libc::c_int = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
/// It may be run, although the system's default is that such a file may not (Linux 6.3 and later).
const MFD_EXEC: libc::c_uint = 0x10;

/// Why there is no sealed copy.
#[derive(Debug)]
pub enum Cannot {
    /// There can be none, of this program or on this system.
    Ever(String),
    /// Something went wrong.
    Now(String),
}

/// A copy of a file in memory, that nobody can change. It lasts while this value or a program that uses it does.
#[derive(Debug)]
pub struct Sealed(File);

impl Sealed {
    /// A program that may be run and not read.
    pub fn program(name: &str, bytes: &[u8]) -> Result<Sealed, Cannot> {
        if !bytes.starts_with(b"\x7fELF") {
            // (what runs a script has to read it)
            return Err(Cannot::Ever("it is started by a script".into()));
        }
        Self::new(name, bytes, 0o111, libc::MFD_CLOEXEC)
    }

    /// A library, for the program started next. Every program started while this value lives
    /// gets it, open: it holds nothing secret, and nobody can change it.
    pub fn library(name: &str, bytes: &[u8]) -> Result<Sealed, Cannot> {
        Self::new(name, bytes, 0o555, 0)
    }

    /// Something that only programs of this user may read, and that a program started next gets if it is
    /// [handed on](hand_on).
    pub fn note(name: &str, bytes: &[u8]) -> Result<Sealed, Cannot> {
        Self::new(name, bytes, 0o400, libc::MFD_CLOEXEC)
    }

    fn new(name: &str, bytes: &[u8], mode: u32, flags: libc::c_uint) -> Result<Sealed, Cannot> {
        let failed = |e: io::Error| Cannot::Now(format!("cannot copy {name} into memory: {e}"));
        let mut file = create(name, flags | libc::MFD_ALLOW_SEALING).map_err(|e| match e.raw_os_error() {
            Some(libc::ENOSYS | libc::EACCES | libc::EPERM | libc::EINVAL) => {
                Cannot::Ever(format!("this system runs no programs from memory ({e})"))
            }
            _ => failed(e),
        })?;
        file.write_all(bytes).map_err(failed)?;
        file.set_permissions(Permissions::from_mode(mode)).map_err(failed)?;
        // SAFETY: these two calls take no pointers, and `file` is open.
        #[allow(unsafe_code)]
        let sealed = unsafe {
            if libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, SEALS) != 0 {
                return Err(failed(io::Error::last_os_error()));
            }
            libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS)
        };
        let now = file.metadata().map_err(failed)?;
        if sealed < 0 || sealed & SEALS != SEALS || now.mode() & 0o7777 != mode || now.len() != bytes.len() as u64 {
            return Err(Cannot::Now(format!("the copy of {name} in memory is not closed as it should be")));
        }
        Ok(Sealed(file))
    }

    /// Where the process that has it open finds it, and one that it starts.
    pub fn path(&self) -> PathBuf {
        format!("/proc/self/fd/{}", self.0.as_raw_fd()).into()
    }
}

/// Have the program that `command` starts get `files`, open, under the numbers they have here: so their
/// [paths](Sealed::path) lead to them there too, and nowhere else. They must live until it is started.
pub fn hand_on(command: &mut std::process::Command, files: &[Sealed]) {
    let files: Vec<libc::c_int> = files.iter().map(|file| file.0.as_raw_fd()).collect();
    let keep = move || {
        for &file in &files {
            // SAFETY: takes no pointers. It changes the new process's own copy of the descriptor only.
            #[allow(unsafe_code)]
            if unsafe { libc::fcntl(file, libc::F_SETFD, 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    };
    // SAFETY: between fork and exec, `keep` only makes a system call for each number in a list that is
    // there already. It takes no lock and no memory.
    #[allow(unsafe_code)]
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(command, keep)
    };
}

fn create(name: &str, flags: libc::c_uint) -> io::Result<File> {
    let name = std::ffi::CString::new(name)?;
    let create = |flags| {
        // SAFETY: `name` ends with a zero and outlives the call. What it returns is checked, and
        // is a new descriptor that only this File owns.
        #[allow(unsafe_code)]
        unsafe {
            match libc::memfd_create(name.as_ptr(), flags) {
                -1 => Err(io::Error::last_os_error()),
                fd => Ok(File::from_raw_fd(fd)),
            }
        }
    };
    // Before Linux 6.3 there was no such flag, and every one could be run.
    create(flags | MFD_EXEC).or_else(|e| if e.raw_os_error() == Some(libc::EINVAL) { create(flags) } else { Err(e) })
}

/// How long a process may take to become the program that it was started as.
const STARTS_WITHIN_MS: u32 = 250;

/// Whether other programs of yours can read the memory of a process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Memory {
    Closed,
    /// Why it is open.
    Open(String),
    /// Why Chatty cannot close it, or tell.
    Unknown(String),
}

/// Try to read the memory of `pid`, a process that this one started and has not waited for yet.
///
/// Any program of yours is refused more often than the one that started it (Yama), so what is
/// refused here is refused to all of them. Three answers of the kernel have to agree. One that
/// has ended counts as closed.
pub fn look(pid: u32) -> Memory {
    if crate::hardening::euid() == 0 || reads_everything() {
        return Memory::Unknown("Chatty runs as administrator, who can read every program".into());
    }
    // Until the new program is there, the process still has the memory of this one, which Linux always lets us read:
    // so one that is open is asked again, for a moment.
    let mut answer = read_a_byte(pid);
    for _ in 0..STARTS_WITHIN_MS {
        if answer != Some(libc::EFAULT) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
        answer = read_a_byte(pid);
    }
    let refused = match answer {
        Some(libc::ESRCH) => return Memory::Closed,
        Some(libc::EPERM) => true,
        Some(libc::ENOSYS) => false, // a kernel without that call: nobody can use it, and it says nothing
        _ => return Memory::Open("process_vm_readv reads it".into()),
    };
    let folder = format!("/proc/{pid}");
    // Its files in /proc belong to you only while its memory is open to you.
    match std::fs::metadata(format!("{folder}/mem")) {
        Ok(file) if file.uid() == crate::hardening::euid() => return unless_it_ended(pid, "its files in /proc are yours"),
        Ok(_) => {}
        // (/proc can be set up to hide what is closed)
        Err(e) if refused && e.kind() == ErrorKind::NotFound => return Memory::Closed,
        Err(e) => return unless_it_ended(pid, &format!("/proc does not tell: {e}")),
    }
    match File::open(format!("{folder}/mem")) {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => Memory::Closed,
        Err(e) => unless_it_ended(pid, &format!("/proc does not tell: {e}")),
        Ok(_) => unless_it_ended(pid, "/proc opens it"),
    }
}

fn unless_it_ended(pid: u32, why: &str) -> Memory {
    if read_a_byte(pid) == Some(libc::ESRCH) {
        Memory::Closed
    } else {
        Memory::Open(why.into())
    }
}

/// Read from an address where nothing is. The error that says whether it was allowed: EFAULT if so.
fn read_a_byte(pid: u32) -> Option<libc::c_int> {
    let mut byte = 0u8;
    let here = libc::iovec { iov_base: (&raw mut byte).cast(), iov_len: 1 };
    let there = libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 1 };
    let pid = libc::pid_t::try_from(pid).ok()?;
    // SAFETY: both lists have one entry and outlive the call; `here` is one byte that can be
    // written. `there` is an address in the other process, which the kernel checks.
    #[allow(unsafe_code)]
    let read = unsafe { libc::process_vm_readv(pid, &here, 1, &there, 1, 0) };
    if read < 0 {
        io::Error::last_os_error().raw_os_error()
    } else {
        None
    }
}

/// Whether this process has the rights to read any file or memory: then that it can read says nothing about others.
fn reads_everything() -> bool {
    const DAC_OVERRIDE: u64 = 1 << 1;
    const DAC_READ_SEARCH: u64 = 1 << 2;
    const SYS_PTRACE: u64 = 1 << 19;
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let rights = status.lines().find_map(|line| u64::from_str_radix(line.strip_prefix("CapEff:")?.trim(), 16).ok());
    rights.is_some_and(|rights| rights & (DAC_OVERRIDE | DAC_READ_SEARCH | SYS_PTRACE) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};

    /// A shell that waits for a line and says it, from its file or from a sealed copy.
    /// (Not `cat`: that is one of many programs in one file on some systems, which may not run from elsewhere.)
    fn shell(sealed: bool) -> Child {
        let copy = Sealed::program("sh", &std::fs::read("/bin/sh").unwrap()).unwrap();
        let mut command = if sealed { Command::new(copy.path()) } else { Command::new("/bin/sh") };
        command.args(["-c", "read -r line; echo \"$line\""]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap()
    }

    fn end(mut child: Child) {
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_copy_runs_and_nobody_changes_it() {
        let copy = Sealed::library("some", b"\x7fELF and more").unwrap();
        assert!((&copy.0).write_all(b"x").is_err() && copy.0.set_len(1).is_err() && copy.0.set_len(100).is_err());
        assert_eq!(std::fs::read(copy.path()).unwrap(), b"\x7fELF and more");
        assert!(matches!(Sealed::program("some", b"#!/bin/sh\n"), Err(Cannot::Ever(_))));
        let mut child = shell(true);
        child.stdin.take().unwrap().write_all(b"it runs\n").unwrap();
        assert_eq!(child.wait_with_output().unwrap().stdout, b"it runs\n");
    }

    #[test]
    fn only_a_program_from_a_sealed_copy_is_closed() {
        let (open, sealed) = (shell(false), shell(true));
        let (saw_open, saw_sealed) = (look(open.id()), look(sealed.id()));
        end(open);
        end(sealed);
        if crate::hardening::euid() == 0 {
            assert!(matches!((saw_open, saw_sealed), (Memory::Unknown(_), Memory::Unknown(_))));
        } else {
            assert!(matches!(saw_open, Memory::Open(_)), "{saw_open:?}");
            assert_eq!(saw_sealed, Memory::Closed);
        }
    }

    /// The one that started it can be faster than the kernel is with the new program. (Here a shell takes that long.)
    #[test]
    fn one_that_is_only_starting_is_not_called_open() {
        let copy = Sealed::program("sh", &std::fs::read("/bin/sh").unwrap()).unwrap();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 0.05; exec \"$0\" -c 'read -r line'"]).arg(copy.path()).stdin(Stdio::piped());
        let files = [copy];
        hand_on(&mut command, &files);
        let child = command.spawn().unwrap();
        let seen = look(child.id());
        end(child);
        assert!(!matches!(seen, Memory::Open(_)), "{seen:?}");
    }

    #[test]
    fn one_that_ended_is_not_called_open() {
        let mut child = shell(true);
        child.kill().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200)); // it ended, and nobody asked yet how
        let seen = look(child.id());
        child.wait().unwrap();
        assert!(!matches!(seen, Memory::Open(_)), "{seen:?}");
    }
}
