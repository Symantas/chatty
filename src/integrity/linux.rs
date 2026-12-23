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

/// Every process, with its names: the kernel's name for it (comm; the
/// script's name for a script) and, where readable, its program file.
pub fn processes() -> Vec<(u32, Vec<String>)> {
    pids()
        .map(|pid| {
            let mut names = vec![name_of(pid)];
            if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
                names.push(exe.to_string_lossy().trim_end_matches(" (deleted)").to_owned());
            }
            (pid, names)
        })
        .collect()
}

/// Whether `target`, an open file's path, is this process's memory.
pub fn is_our_memory(target: &str, own: u32) -> bool {
    let Some(rest) = target.strip_prefix(&format!("/proc/{own}/")) else { return false };
    rest == "mem" || rest.starts_with("task/") && rest.ends_with("/mem")
}

/// The processes other than this one with this one's memory open (opened before
/// Chatty became undumpable, or by root). Only processes whose open files
/// can be listed are seen: your own, or all of them as root.
pub fn memory_holders() -> Vec<String> {
    let own = std::process::id();
    let holds = |pid: u32| {
        let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
        fds.filter_map(Result::ok).find_map(|fd| {
            let target = std::fs::read_link(fd.path()).ok()?;
            is_our_memory(&target.to_string_lossy(), own)
                .then(|| format!("{} (process {pid}) has Chatty's memory open, to read or change it", name_of(pid)))
        })
    };
    pids().filter(|&pid| pid != own).filter_map(holds).collect()
}
