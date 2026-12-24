// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the watchdog looks at on Linux, mostly through /proc.

use super::*;
use std::collections::BTreeSet;
use std::os::unix::fs::FileExt;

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
    let own = std::fs::read_link("/proc/self/exe").unwrap_or_default();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let mut found: Vec<String> = parse_maps(&maps)
        .into_iter()
        .filter(|m| executable(m) && file_backed(m) && std::path::Path::new(&m.path) != own)
        .filter(|m| !SYSTEM_LIBRARIES.iter().any(|dir| m.path.starts_with(dir)))
        .map(|m| m.path)
        .collect();
    found.dedup();
    found
}

pub fn foreign_code(known: &[CodeRegion]) -> Vec<String> {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    parse_maps(&maps).iter().filter_map(|m| foreign(m, known)).collect()
}

pub fn hash(mem: &std::fs::File, start: u64, end: u64) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut at = start;
    while at < end {
        let n = ((end - at) as usize).min(buffer.len());
        mem.read_exact_at(&mut buffer[..n], at).ok()?;
        digest(&buffer[..n], &mut hasher);
        at += n as u64;
    }
    Some(hasher.finalize().into())
}

/// Whether the region `m` of memory still holds exactly what its file on
/// disk has there. Code needs no relocation once loaded (no text
/// relocations in PIE programs and shared libraries), so any difference
/// is a hook put in before the watch began. Unknown counts as yes.
pub fn matches_file(mem: &std::fs::File, m: &Mapping) -> bool {
    let Ok(file) = std::fs::File::open(&m.path) else { return true };
    let Ok(size) = file.metadata().map(|meta| meta.len()) else { return true };
    let len = (m.end - m.start).min(size.saturating_sub(m.offset)); // past the end of the file is zeros
    let (mut on_disk, mut in_memory) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    let mut done = 0;
    while done < len {
        let n = ((len - done) as usize).min(on_disk.len());
        if file.read_exact_at(&mut on_disk[..n], m.offset + done).is_err()
            || mem.read_exact_at(&mut in_memory[..n], m.start + done).is_err()
        {
            return true;
        }
        if on_disk[..n] != in_memory[..n] {
            return false;
        }
        done += n as u64;
    }
    true
}

/// Every file-backed executable region now: Chatty and its libraries.
pub fn baseline(mem: &std::fs::File) -> Vec<CodeRegion> {
    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else { return Vec::new() };
    parse_maps(&maps)
        .into_iter()
        .filter(|m| executable(m) && file_backed(m))
        .filter_map(|m| {
            let hash = hash(mem, m.start, m.end)?;
            let name = m.path.rsplit('/').next().unwrap_or(&m.path).to_owned();
            let pristine = matches_file(mem, &m);
            Some(CodeRegion { start: m.start, end: m.end, inode: m.inode, name, hash, pristine })
        })
        .collect()
}

/// TracerPid in the text of a /proc status file.
pub fn tracer_pid(status: &str) -> Option<u32> {
    let pid: u32 = status.lines().find_map(|l| l.strip_prefix("TracerPid:"))?.trim().parse().ok()?;
    (pid != 0).then_some(pid)
}

fn name_of(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm")).map(|n| n.trim().to_owned()).unwrap_or_else(|_| "?".into())
}

/// Every process tracing this one. Linux attaches a debugger to a single
/// thread, and each thread's status names only its own, so all are read.
pub fn tracers() -> Vec<String> {
    let threads = std::fs::read_dir("/proc/self/task").into_iter().flatten().filter_map(|e| Some(e.ok()?.path().join("status")));
    let found: BTreeSet<u32> = std::iter::once("/proc/self/status".into())
        .chain(threads)
        .filter_map(|status| tracer_pid(&std::fs::read_to_string(status).ok()?)) // a thread may have ended meanwhile
        .collect();
    found.into_iter().map(|pid| format!("process {pid}, {}", name_of(pid))).collect()
}

fn pids() -> impl Iterator<Item = u32> {
    std::fs::read_dir("/proc").into_iter().flatten().filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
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
    let path = std::ffi::CString::new(path).ok()?;
    let wanted = libc::STATX_INO | libc::STATX_UID;
    // SAFETY: all zeros is a valid value of this plain struct of numbers.
    let mut found: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `path` ends in a zero byte, and `found` is writable and of the type the call fills in.
    let failed = unsafe { libc::statx(libc::AT_FDCWD, path.as_ptr(), libc::AT_STATX_DONT_SYNC, wanted, &mut found) };
    (failed == 0).then_some(FileId { device: (found.stx_dev_major, found.stx_dev_minor), inode: found.stx_ino, owner: found.stx_uid })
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
            program: std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|exe| exe.to_string_lossy().into_owned()),
        })
        .collect()
}

/// The names of the kernel's modules, which only an administrator can load.
pub fn modules() -> Vec<String> {
    let text = std::fs::read_to_string("/proc/modules").unwrap_or_default();
    text.lines().filter_map(|line| Some(line.split(' ').next()?.to_owned())).collect()
}

/// Every file that is this process's memory: /proc has one for the process
/// and more for each of its threads.
fn our_memory() -> Vec<FileId> {
    let own = std::process::id();
    let threads = std::fs::read_dir(format!("/proc/{own}/task")).into_iter().flatten();
    threads
        .filter_map(|thread| thread.ok()?.file_name().into_string().ok())
        .flat_map(|thread| [format!("/proc/{own}/task/{thread}/mem"), format!("/proc/{thread}/mem")])
        .chain([format!("/proc/{own}/mem")])
        .filter_map(|path| file_id(&path))
        .collect()
}

/// Whether the open file `fd` of process `pid` is one of `memory`. What the
/// file is called is no evidence either way: a program can show any path for
/// it, by what it mounts where.
fn is_open_in(pid: u32, fd: &str, memory: &[FileId]) -> bool {
    let link = format!("/proc/{pid}/fd/{fd}");
    let Ok(name) = std::fs::read_link(&link) else { return false };
    let name = name.to_string_lossy();
    if !name.starts_with('/') {
        return false; // a socket, a pipe: most of what is open
    }
    // Rule out the others without following the link: for a file on a network
    // drive, that alone may wait for the network.
    let info = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")).unwrap_or_default();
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
    let holds = |pid: u32| {
        let mut fds = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?.filter_map(Result::ok);
        fds.any(|fd| is_open_in(pid, &fd.file_name().to_string_lossy(), &memory))
            .then(|| format!("{} (process {pid}) has Chatty's memory open, to read or change it", name_of(pid)))
    };
    pids().filter(|&pid| pid != own).filter_map(holds).collect()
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
        std::fs::read_dir(format!("/proc/{pid}/fd")).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
            && !of_the_kernel(&std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default())
    };
    pids().filter(refused).count()
}

/// What `memory_holders` could not look into, for people to read.
pub fn not_inspected() -> Option<String> {
    // Every system has a process 1: without it, /proc hides the programs of others (hidepid).
    if !std::path::Path::new("/proc/1").exists() {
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
mod tests;
