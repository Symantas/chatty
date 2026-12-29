// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the watchdog looks at on Linux, mostly through /proc.

use super::*;
use crate::lockdown::sums::Sums;
use std::collections::BTreeSet;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;

pub mod proc;
pub use proc::{remember_limits, unseen};

/// One line of /proc/<pid>/maps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    pub perms: String,
    pub offset: u64,
    pub inode: u64,
    pub path: String,
}

pub fn parse_maps(text: &str) -> Vec<Mapping> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.splitn(6, ' ');
            let (range, perms, offset, _dev, inode) = (fields.next()?, fields.next()?, fields.next()?, fields.next()?, fields.next()?);
            let path = fields.next().unwrap_or("").trim_start().to_owned();
            let (start, end) = range.split_once('-')?;
            Some(Mapping {
                start: u64::from_str_radix(start, 16).ok()?,
                end: u64::from_str_radix(end, 16).ok()?,
                perms: perms.to_owned(),
                offset: u64::from_str_radix(offset, 16).ok()?,
                inode: inode.parse().ok()?,
                path,
            })
        })
        .collect()
}

fn executable(m: &Mapping) -> bool {
    m.perms.as_bytes().get(2) == Some(&b'x')
}

fn file_backed(m: &Mapping) -> bool {
    m.inode != 0 && m.path.starts_with('/') && !m.path.starts_with("/memfd:") && !m.path.ends_with(" (deleted)")
}

/// Where libraries legitimately come from (glibc loads NSS modules late, from here).
const SYSTEM_LIBRARIES: [&str; 8] =
    ["/lib/", "/lib64/", "/lib32/", "/usr/lib/", "/usr/lib64/", "/usr/lib32/", "/nix/store/", "/gnu/store/"];

/// Why `m` is foreign code, if it is.
pub fn foreign(m: &Mapping, known: &[CodeRegion]) -> Option<String> {
    if !executable(m) || known.iter().any(|k| k.inode == m.inode && k.start <= m.start && m.end <= k.end) {
        return None;
    }
    match m.path.as_str() {
        // The kernel's own, in every process; the last two on 32-bit ARM.
        "[vdso]" | "[vsyscall]" | "[sigpage]" | "[vectors]" => None,
        "[uprobes]" => Some("a kernel uprobe on Chatty's code (someone with administrator rights is tracing it)".into()),
        p if p.starts_with("/memfd:") => Some(format!("code loaded from memory ({p}), as fileless malware does")),
        p if p.ends_with(" (deleted)") => Some(format!("code from a deleted file ({p})")),
        p if !file_backed(m) => Some(format!(
            "{:#x}-{:#x} {} is executable but no file backs it (injected code?)",
            m.start,
            m.end,
            if p.is_empty() { "memory" } else { p }
        )),
        p if SYSTEM_LIBRARIES.iter().any(|dir| p.starts_with(dir)) => None,
        p => Some(format!("a library loaded from {p}, outside the system's library directories")),
    }
}

/// The libraries in Chatty that come from outside the system's folders.
pub fn libraries_from_elsewhere() -> Vec<String> {
    let own = proc::read_link("/proc/self/exe").unwrap_or_default();
    let maps = proc::read("/proc/self/maps").unwrap_or_default();
    let mut found: Vec<String> = parse_maps(&maps)
        .into_iter()
        .filter(|m| executable(m) && file_backed(m) && Path::new(&m.path) != own)
        .filter(|m| !SYSTEM_LIBRARIES.iter().any(|dir| m.path.starts_with(dir)))
        .map(|m| m.path)
        .collect();
    found.dedup();
    found
}

pub fn foreign_code(known: &[CodeRegion]) -> Vec<String> {
    let maps = proc::read("/proc/self/maps").unwrap_or_default();
    parse_maps(&maps).iter().filter_map(|m| foreign(m, known)).collect()
}

/// Copy this process's own memory at `start` into `into`. Unlike `/proc/self/mem`, this needs no file: none
/// that a closed process may not open, and none that a child of Chatty holds a copy of. And unlike a
/// pointer, it gives an error for memory that is gone.
///
/// Whoever starts a program can have another one answer its system calls (seccomp). That one can say "done",
/// but not write here. So each call also copies a mark, and it counts only if the mark arrived.
#[allow(unsafe_code)]
fn read_own(start: u64, into: &mut [u8]) -> io::Result<()> {
    const MARK: [u8; 16] = *b"copied by Linux.";
    let (mark, mut arrived) = (MARK, [0u8; 16]);
    let part = |base: *mut u8, len: usize| libc::iovec { iov_base: base.cast(), iov_len: len };
    let whole = into.len() + MARK.len();
    let from = [part(start as *mut u8, into.len()), part(mark.as_ptr().cast_mut(), MARK.len())];
    let to = [part(into.as_mut_ptr(), into.len()), part(arrived.as_mut_ptr(), MARK.len())];
    // SAFETY: the kernel writes only to `to`: two buffers borrowed or owned here, of the lengths given. It checks
    // the addresses in `from` itself, and only reads there.
    let copied = unsafe { libc::process_vm_readv(std::process::id() as libc::pid_t, to.as_ptr(), 2, from.as_ptr(), 2, 0) };
    if copied < 0 {
        return Err(io::Error::last_os_error());
    }
    // (the compiler can't see that the call changed `arrived`: it must read it again)
    if copied as usize != whole || std::hint::black_box(arrived) != MARK {
        return Err(io::Error::other("the system did not copy all of it"));
    }
    Ok(())
}

/// The hash of our memory at `start..end`, to compare with another one from here.
pub fn hash(start: u64, end: u64) -> io::Result<[u8; 32]> {
    let mut hasher = CodeHasher::new();
    read_through(start, end, |part| {
        hasher.update(part);
    })?;
    Ok(hasher.finalize().into())
}

/// The same as SHA-256, as root wrote it down.
pub fn sha256(start: u64, end: u64) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    read_through(start, end, |part| hasher.update(part))?;
    Ok(hasher.finalize().into())
}

/// Hand all of our memory at `start..end` to `take`, in order.
fn read_through(start: u64, end: u64, mut take: impl FnMut(&[u8])) -> io::Result<()> {
    let mut buffer = vec![0u8; PART];
    let mut at = start;
    while at < end {
        let n = ((end - at) as usize).min(buffer.len());
        read_own(at, &mut buffer[..n])?;
        take(&buffer[..n]);
        at += n as u64;
    }
    Ok(())
}

/// Whether the code of `region` is still in Chatty. A library may be unloaded; code that is there but can't be
/// read is another matter. Unknown counts as yes.
pub fn still_there(region: &CodeRegion) -> bool {
    let Ok(maps) = proc::read("/proc/self/maps") else { return true };
    parse_maps(&maps).iter().any(|m| executable(m) && m.inode == region.inode && m.start < region.end && region.start < m.end)
}

/// Whether the region `m` of memory still holds exactly what its file on
/// disk has there. Code needs no relocation once loaded (no text
/// relocations in PIE programs and shared libraries), so any difference
/// is a hook put in before the watch began. An error says why it can't be told.
///
/// The locked program can't be read, not even by itself. It is compared with
/// what root wrote down about it (`lockdown::sums`), and the kernel must say that
/// every page is still the file's own (see `untouched`).
pub fn matches_file(m: &Mapping) -> io::Result<bool> {
    let file = match std::fs::File::open(&m.path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            // Another file in the program's place is not the one that runs.
            let own = proc::read_link("/proc/self/exe")?;
            if own == Path::new(&m.path) {
                let running = file_id("/proc/self/exe").ok_or_else(|| io::Error::other("the system doesn't say which file runs"))?;
                if file_id(&m.path) != Some(running) {
                    return Ok(false);
                }
            }
            let untouched = untouched(&proc::read("/proc/self/smaps")?, m);
            if untouched == Some(false) {
                return Ok(false);
            }
            let sums = Sums::of(Path::new(&m.path)).map_err(io::Error::other)?;
            // Code that is not cut into the parts that root saw was made writable since.
            let Some((length, expected)) = sums.code(m.offset, m.end - m.start) else { return Ok(false) };
            if sha256(m.start, m.start + length)? != expected {
                return Ok(false);
            }
            return untouched.ok_or_else(|| io::Error::other("its file can't be read, and the system doesn't say whether it was changed"));
        }
        Err(e) => return Err(e),
    };
    let len = (m.end - m.start).min(file.metadata()?.len().saturating_sub(m.offset)); // past the end of the file is zeros
    let (mut on_disk, mut in_memory) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    let mut done = 0;
    while done < len {
        let n = ((len - done) as usize).min(on_disk.len());
        file.read_exact_at(&mut on_disk[..n], m.offset + done)?;
        read_own(m.start + done, &mut in_memory[..n])?;
        if on_disk[..n] != in_memory[..n] {
            return Ok(false);
        }
        done += n as u64;
    }
    Ok(true)
}

/// Whether every page of `m` is still the file's own, from the text of
/// /proc/self/smaps. Whoever writes to code (a debugger, a hook), even to put
/// the old bytes back, makes the kernel give the process a copy of that page,
/// which no longer belongs to the file: it counts as anonymous, or as swapped
/// out. None if the text doesn't say so for all of `m`.
pub fn untouched(smaps: &str, m: &Mapping) -> Option<bool> {
    let (mut covered, mut copied) = (0, 0);
    let mut lines = smaps.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(part) = parse_maps(line).pop() else { continue };
        let (mut anonymous, mut swapped) = (None, None);
        while let Some(field) = lines.next_if(|line| parse_maps(line).is_empty()) {
            let kilobytes = |name| field.strip_prefix(name)?.trim().strip_suffix(" kB")?.parse::<u64>().ok();
            anonymous = anonymous.or_else(|| kilobytes("Anonymous:"));
            // (not "Swap:", which also counts a file in memory, tmpfs, that is itself swapped out)
            swapped = swapped.or_else(|| kilobytes("SwapPss:"));
        }
        if part.start < m.end && m.start < part.end {
            if part.inode != m.inode {
                return Some(false);
            }
            covered += part.end.min(m.end) - part.start.max(m.start);
            copied += anonymous?.saturating_add(swapped?);
        }
    }
    (covered == m.end - m.start).then_some(copied == 0)
}

/// Where Chatty's own code is in its program file, and how much room each part has in memory.
pub fn own_code() -> Vec<(u64, u64)> {
    let own = proc::read_link("/proc/self/exe").unwrap_or_default();
    let maps = proc::read("/proc/self/maps").unwrap_or_default();
    let maps = parse_maps(&maps).into_iter().filter(|m| executable(m) && file_backed(m) && Path::new(&m.path) == own);
    maps.map(|m| (m.offset, m.end - m.start)).collect()
}

/// Whether there is something to compare Chatty's own code with: its program file, or what root wrote down about it.
pub fn can_compare() -> Result<(), String> {
    let own = proc::read_link("/proc/self/exe").map_err(|e| format!("it cannot find Chatty's program: {e}"))?;
    match std::fs::File::open(&own) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Sums::of(&own).map(drop).map_err(|why| {
            format!("only root can read Chatty's program, {}, but {why}. To correct that: chatty guard lock", own.display())
        }),
        _ => Ok(()),
    }
}

/// Every file-backed executable region now: Chatty and its libraries. An error
/// says which can't be checked: then the watch does not begin.
pub fn baseline() -> Result<Vec<CodeRegion>, String> {
    let maps = proc::read("/proc/self/maps").map_err(|e| format!("it cannot list Chatty's own code (/proc/self/maps: {e})"))?;
    parse_maps(&maps)
        .into_iter()
        .filter(|m| executable(m) && file_backed(m))
        .map(|m| {
            let name = m.path.rsplit('/').next().unwrap_or(&m.path).to_owned();
            let hash = hash(m.start, m.end).map_err(|e| format!("it cannot read Chatty's own code in memory ({name}: {e})"))?;
            let pristine = matches_file(&m).map_err(|e| format!("it cannot compare Chatty's code with its file ({name}: {e})"))?;
            Ok(CodeRegion { start: m.start, end: m.end, inode: m.inode, name, hash, pristine })
        })
        .collect()
}

/// TracerPid in the text of a /proc status file.
pub fn tracer_pid(status: &str) -> Option<u32> {
    let pid: u32 = status.lines().find_map(|l| l.strip_prefix("TracerPid:"))?.trim().parse().ok()?;
    (pid != 0).then_some(pid)
}

fn name_of(pid: u32) -> String {
    proc::read(format!("/proc/{pid}/comm")).map(|n| n.trim().to_owned()).unwrap_or_else(|_| "?".into())
}

/// Every process tracing this one. Linux attaches a debugger to a single
/// thread, and each thread's status names only its own, so all are read.
pub fn tracers() -> Vec<String> {
    let threads = proc::list("/proc/self/task").into_iter().flatten().map(|thread| format!("/proc/self/task/{thread}/status"));
    let found: BTreeSet<u32> = std::iter::once("/proc/self/status".into())
        .chain(threads)
        .filter_map(|status| tracer_pid(&proc::read(status).ok()?)) // a thread may have ended meanwhile
        .collect();
    found.into_iter().map(|pid| format!("process {pid}, {}", name_of(pid))).collect()
}

fn pids() -> impl Iterator<Item = u32> {
    proc::list("/proc").into_iter().flatten().filter_map(|name| name.parse().ok())
}

/// Which file it is: device, inode, and who owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    device: (u32, u32),
    inode: u64,
    owner: u32,
}

/// Which file `path` leads to. It never asks a file system that another
/// program or computer answers for (FUSE, NFS): one that keeps its answer to
/// itself would hold up the watchdog for ever.
#[allow(unsafe_code)]
pub fn file_id(path: &str) -> Option<FileId> {
    let (mut folder, mut name) = (None, path);
    if let Some((parent, last)) = path.rsplit_once('/').filter(|(parent, _)| parent.starts_with("/proc")) {
        proc::metadata(path).ok()?; // whether it is /proc's own
        (folder, name) = (Some(proc::open(Path::new(parent), libc::O_PATH).ok()?), last);
    }
    let within = folder.as_ref().map_or(libc::AT_FDCWD, std::os::fd::AsRawFd::as_raw_fd);
    let path = std::ffi::CString::new(name).ok()?;
    let wanted = libc::STATX_INO | libc::STATX_UID;
    // SAFETY: all zeros is a valid value of this plain struct of numbers.
    let mut found: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `within` is open, `path` ends in a zero byte, and `found` is writable and of the type the call fills in.
    let failed = unsafe { libc::statx(within, path.as_ptr(), libc::AT_STATX_DONT_SYNC, wanted, &mut found) };
    (failed == 0).then_some(FileId { device: (found.stx_dev_major, found.stx_dev_minor), inode: found.stx_ino, owner: found.stx_uid })
}

/// The number that the system's first user namespace has in every Linux.
pub const FIRST_USERS: u64 = 0xEFFF_FFFD;

/// Whether Chatty runs in a part of the system that another program made, and rules over: a user
/// namespace. Any program may make one. In it, it can read what is closed to others, and put any
/// file in any place, also in that of Chatty's program.
pub fn namespace_risk() -> Option<String> {
    let path = "/proc/self/ns/user";
    // (what the link says, not the file it leads to: that one can be shown in another place)
    let number = |link: &Path| link.to_str()?.strip_prefix("user:[")?.strip_suffix(']')?.parse().ok();
    let why = match proc::read_link(path) {
        Ok(link) => match number(&link) {
            Some(users) if proc::sure() || users != FIRST_USERS => return judge_namespace(users),
            Some(_) => "it runs on Linux before 5.6, or something refuses it the call openat2".into(),
            None => link.display().to_string(),
        },
        Err(e) => e.to_string(), // (also on a Linux that was built without them, where nothing else is to be had)
    };
    Some(format!("Chatty can't tell whether it runs in a part of this system that another program made ({path}: {why})"))
}

pub fn judge_namespace(users: u64) -> Option<String> {
    (users != FIRST_USERS).then(|| {
        "Chatty runs in a user namespace: a part of this system where the program that made it has an administrator's rights. \
         Some containers and sandboxes work that way. If you use none, don't go on"
            .into()
    })
}

/// Where only an administrator installs programs.
const SYSTEM_PROGRAMS: [&str; 9] = ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/nix/store/", "/gnu/store/"];

/// Whether process `pid` really runs the installed program `path`, which is
/// what its link says. The link alone proves nothing: in a namespace of its
/// own, a program can put any file at any path. So this looks at what is there
/// for Chatty, and whether that is the file the process runs.
pub fn runs_installed(pid: u32, path: &str) -> bool {
    // (Only paths there are looked up: elsewhere, whoever owns the folder could hold up the answer.)
    SYSTEM_PROGRAMS.iter().any(|dir| path.starts_with(dir))
        && file_id(path).is_some_and(|file| file.owner == 0 && file_id(&format!("/proc/{pid}/exe")) == Some(file))
}

/// One running program.
pub struct Process {
    pub pid: u32,
    /// The kernel's name for it (comm): a script's is the script's, and any
    /// program can choose its own. At most 15 bytes.
    pub name: String,
    /// The path of its program file, where Chatty may see it.
    pub program: Option<String>,
}

pub fn processes() -> Vec<Process> {
    pids()
        .map(|pid| Process {
            pid,
            name: name_of(pid),
            program: proc::read_link(format!("/proc/{pid}/exe")).ok().map(|exe| exe.to_string_lossy().into_owned()),
        })
        .collect()
}

/// The names of the kernel's modules, which only an administrator can load.
pub fn modules() -> Vec<String> {
    let text = proc::read("/proc/modules").unwrap_or_default();
    text.lines().filter_map(|line| Some(line.split(' ').next()?.to_owned())).collect()
}

/// Every file that is the memory of process `pid`: /proc has one for the process
/// and more for each of its threads.
fn memory_of(pid: u32) -> Vec<FileId> {
    let threads = proc::list(format!("/proc/{pid}/task")).into_iter().flatten();
    threads
        .flat_map(|thread| [format!("/proc/{pid}/task/{thread}/mem"), format!("/proc/{thread}/mem")])
        .chain([format!("/proc/{pid}/mem")])
        .filter_map(|path| file_id(&path))
        .collect()
}

fn our_memory() -> Vec<FileId> {
    memory_of(std::process::id())
}

/// Whether the open file `fd` of process `pid` is one of `memory`. What the
/// file is called is no evidence either way: a program can show any path for
/// it, by what it mounts where.
fn is_open_in(pid: u32, fd: &str, memory: &[FileId]) -> bool {
    let link = format!("/proc/{pid}/fd/{fd}");
    let Ok(name) = proc::read_link(&link) else { return false };
    let name = name.to_string_lossy();
    if !name.starts_with('/') {
        return false; // a socket, a pipe: most of what is open
    }
    // Rule out the others without following the link: for a file on a network
    // drive, that alone may wait for the network.
    let info = proc::read(format!("/proc/{pid}/fdinfo/{fd}")).unwrap_or_default();
    let possible = match inode_in(&info) {
        Some(inode) => memory.iter().any(|m| m.inode == inode),
        None => name.trim_end_matches(" (deleted)").ends_with("/mem"), // before Linux 5.14
    };
    possible && file_id(&link).is_some_and(|file| memory.iter().any(|m| (m.device, m.inode) == (file.device, file.inode)))
}

/// The inode in the text of a /proc fdinfo file.
pub fn inode_in(fdinfo: &str) -> Option<u64> {
    fdinfo.lines().find_map(|line| line.strip_prefix("ino:"))?.trim().parse().ok()
}

/// The processes other than this one with this one's memory open (opened before
/// Chatty became undumpable, or by root). Only processes whose open files
/// can be listed are seen: your own, or all of them as root (see `closed`).
///
/// Reading memory with process_vm_readv opens no file, so it can't be seen
/// here. It is refused: to your other programs because Chatty is undumpable
/// (`hardening`; Yama refuses most of them as well), and to root by the
/// kernel guard only.
pub fn memory_holders() -> Vec<String> {
    let own = std::process::id();
    let memory = our_memory();
    if memory.is_empty() {
        proc::blind("which file is Chatty's memory can't be told, so neither who has it open".into());
        return Vec::new();
    }
    open_in_others(&memory, &[own])
}

/// The same for all of Chatty's processes, `parts`. An error if which files their memory is can't be told.
pub fn holders_of(parts: &[u32]) -> Result<Vec<String>, String> {
    // Where /proc hides the programs of others (hidepid), it hides those too, as they are closed: then only
    // what can be seen is looked at, as `not_inspected` says.
    let hidden = !Path::new("/proc/1").exists();
    let mut memory = Vec::new();
    for &pid in parts {
        let files = memory_of(pid);
        // (one that has ended has none)
        if files.is_empty() && !hidden && Path::new(&format!("/proc/{pid}/mem")).exists() {
            return Err("which file is Chatty's memory can't be told, so neither who has it open".into());
        }
        memory.extend(files);
    }
    Ok(open_in_others(&memory, parts))
}

/// Who has one of the files `memory` open, but for the processes `own`.
fn open_in_others(memory: &[FileId], own: &[u32]) -> Vec<String> {
    let holds = |pid: u32| {
        let fds = proc::list(format!("/proc/{pid}/fd")).ok()?;
        fds.iter()
            .any(|fd| is_open_in(pid, fd, memory))
            .then(|| format!("{} (process {pid}) has Chatty's memory open, to read or change it", name_of(pid)))
    };
    pids().filter(|pid| !own.contains(pid)).filter_map(holds).collect()
}

/// Whether the text of a /proc stat file is that of a thread of the kernel's own.
pub fn of_the_kernel(stat: &str) -> bool {
    const PF_KTHREAD: u32 = 0x0020_0000;
    // The name, in brackets, may hold anything, brackets and spaces too.
    let flags = stat.rsplit_once(") ").and_then(|(_, rest)| rest.split(' ').nth(6)?.parse::<u32>().ok());
    flags.is_some_and(|flags| flags & PF_KTHREAD != 0)
}

/// How many programs run whose open files Chatty may not list, so that it
/// can't tell whether they have its memory open.
fn closed() -> usize {
    let refused = |pid: &u32| {
        let folder = proc::open(Path::new(&format!("/proc/{pid}/fd")), libc::O_RDONLY | libc::O_DIRECTORY);
        folder.is_err_and(|e| matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidData))
            && !of_the_kernel(&std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default())
    };
    pids().filter(refused).count()
}

/// What `memory_holders` could not look into, for people to read.
pub fn not_inspected() -> Option<String> {
    // Every system has a process 1: without it, /proc hides the programs of others (hidepid).
    if !Path::new("/proc/1").exists() {
        return Some("this system hides other users' programs, so Chatty can't look for spy tools among them".into());
    }
    if our_memory().is_empty() {
        return Some("this system doesn't say which file Chatty's memory is, so Chatty can't tell who has it open".into());
    }
    let programs = match closed() {
        0 => return None,
        1 => "1 program".to_owned(),
        n => format!("{n} programs"),
    };
    Some(format!("{programs} of the system, of other users or closed like Chatty: known by name only, not by what they have open"))
}

#[cfg(test)]
pub mod tests;
