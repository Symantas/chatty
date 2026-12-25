// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A locked program that nobody but root can read (mode 711), and what it is checked against (Linux).
//!
//! Linux closes a program whose file its user can't read to that user's other programs, from its first
//! instruction: nobody can open its memory before it has closed itself. But then Chatty can't read
//! its own file either, to compare its code in memory with it, or to see which version is locked.
//! So root writes down the hashes of the file next to it, where everyone can read them.

use std::fs::{File, Metadata, Permissions};
use std::io::{Error, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::crypto::sha256;

const FIRST_LINE: &str = "Hashes of Chatty's program, which only root can read. Written by: chatty guard on";

/// A part of the program that is loaded as code: where it is in the file, how long, and its SHA-256.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Code {
    offset: u64,
    length: u64,
    hash: [u8; 32],
}

/// What root wrote down about a program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sums {
    /// Which file they are of: its size, and when it was last changed. Everyone may ask that of a file.
    file: (u64, i64, i64),
    program: [u8; 32],
    code: Vec<Code>,
}

/// Where the hashes of `program` are.
pub fn place(program: &Path) -> PathBuf {
    let mut place = program.as_os_str().to_owned();
    place.push(".sums");
    place.into()
}

/// Whether only root can change it, going by the file alone. (Who can change the folder can change the program too.)
fn only_root_changes(info: &Metadata) -> bool {
    info.uid() == 0 && info.mode() & 0o022 == 0
}

fn which(info: &Metadata) -> (u64, i64, i64) {
    (info.len(), info.mtime(), info.mtime_nsec())
}

impl Sums {
    /// The hashes of `program` as it is now. The error says what is wrong with them, to follow "but".
    pub fn of(program: &Path) -> Result<Sums, String> {
        let place = place(program);
        let cannot = |e: Error| format!("{}, which has its hashes, can't be read: {e}", place.display());
        // (looked at first, without following a link: a pipe would never end)
        let info = std::fs::symlink_metadata(&place).map_err(cannot)?;
        if !info.is_file() || !only_root_changes(&info) || info.len() > 64 << 10 {
            return Err(format!("{}, which has its hashes, is not a file that only root can change", place.display()));
        }
        let text = std::fs::read_to_string(&place).map_err(cannot)?;
        let sums = Self::parse(&text).ok_or_else(|| format!("{} doesn't have its hashes", place.display()))?;
        let info = std::fs::metadata(program).map_err(|e| format!("it can't be found: {e}"))?;
        if !only_root_changes(&info) {
            return Err("someone other than root can change it".into());
        }
        if sums.file != which(&info) {
            return Err(format!("{} has the hashes of another version", place.display()));
        }
        Ok(sums)
    }

    /// Read what [`text`](Self::text) wrote. None if it is anything else.
    pub fn parse(text: &str) -> Option<Sums> {
        let mut lines = text.strip_suffix('\n')?.lines();
        (lines.next()? == FIRST_LINE).then_some(())?;
        let hash = |text: &str| -> Option<[u8; 32]> { hex::decode(text).ok()?.try_into().ok() };
        let fields = |line: &str| -> Option<[String; 4]> { line.split(' ').map(str::to_owned).collect::<Vec<_>>().try_into().ok() };
        let [_, size, seconds, nanoseconds] = fields(lines.next()?).filter(|f| f[0] == "file")?;
        let program = hash(lines.next()?.strip_prefix("program ")?)?;
        let code = lines
            .map(|line| {
                let [_, offset, length, sum] = fields(line).filter(|f| f[0] == "code")?;
                Some(Code { offset: offset.parse().ok()?, length: length.parse().ok()?, hash: hash(&sum)? })
            })
            .collect::<Option<Vec<_>>>()?;
        let file = (size.parse().ok()?, seconds.parse().ok()?, nanoseconds.parse().ok()?);
        (!code.is_empty()).then_some(Sums { file, program, code })
    }

    pub fn text(&self) -> String {
        let (size, seconds, nanoseconds) = self.file;
        let mut text = format!("{FIRST_LINE}\nfile {size} {seconds} {nanoseconds}\nprogram {}\n", hex::encode(self.program));
        for Code { offset, length, hash } in &self.code {
            text += &format!("code {offset} {length} {}\n", hex::encode(hash));
        }
        text
    }

    /// Whether the program is these bytes.
    pub fn is(&self, program: &[u8]) -> bool {
        self.program == sha256(program)
    }

    /// For the part of the file that is loaded as code, from `offset`, into `room` bytes of memory: how many
    /// bytes of it come from the file, and their SHA-256. None if root wrote down nothing about that part.
    pub fn code(&self, offset: u64, room: u64) -> Option<(u64, [u8; 32])> {
        let length = room.min(self.file.0.saturating_sub(offset)); // past the end of the file is zeros
        self.code.iter().find(|code| (code.offset, code.length) == (offset, length)).map(|code| (length, code.hash))
    }
}

/// Whether nobody but root can read `program`, and what replaces that is there. The error says what is wrong.
pub fn check(program: &Path) -> Result<(), String> {
    let info = std::fs::metadata(program).map_err(|e| format!("it can't be found: {e}"))?;
    if info.mode() & 0o044 != 0 {
        return Err("everyone can read it, so your other programs can get in as it starts".into());
    }
    Sums::of(program).map(drop)
}

/// As root, in the program itself where it is installed: write down its hashes, then close it to everyone else.
/// In this order: it is never closed without them. `code` is where its code is in the file, and how much
/// room that has in memory.
pub fn close(program: &Path, code: &[(u64, u64)]) -> std::io::Result<()> {
    let refused = |why: &str| Error::new(ErrorKind::PermissionDenied, why.to_owned());
    // The program that runs, whatever is in its place by now.
    let running = File::open("/proc/self/exe")?;
    let info = running.metadata()?;
    let there = std::fs::symlink_metadata(program)?;
    if (info.dev(), info.ino()) != (there.dev(), there.ino()) {
        return Err(refused("another program took its place"));
    }
    let folder = program.parent().ok_or(ErrorKind::InvalidInput)?;
    if !only_root_changes(&info) || !only_root_changes(&std::fs::metadata(folder)?) {
        return Err(refused("someone other than root can change it"));
    }
    let bytes = std::fs::read("/proc/self/exe")?;
    let part = |&(offset, room): &(u64, u64)| {
        let length = room.min(info.len().saturating_sub(offset));
        let bytes = bytes.get(usize::try_from(offset).ok()?..usize::try_from(offset + length).ok()?)?;
        Some(Code { offset, length, hash: sha256(bytes) })
    };
    let code = code.iter().map(part).collect::<Option<Vec<_>>>().filter(|code| !code.is_empty());
    let sums = Sums { file: which(&info), program: sha256(&bytes), code: code.ok_or_else(|| refused("its code can't be found"))? };
    if !Sums::of(program).is_ok_and(|now| now == sums) {
        let mut file = tempfile::Builder::new().prefix(".chatty.").tempfile_in(folder)?;
        file.write_all(sums.text().as_bytes())?;
        file.as_file().set_permissions(Permissions::from_mode(0o644))?; // whatever the umask is
        file.as_file().sync_all()?;
        file.persist(place(program)).map_err(|e| e.error)?;
    }
    if info.mode() & 0o7777 != 0o711 {
        running.set_permissions(Permissions::from_mode(0o711))?;
    }
    // Not every file system keeps what it is told.
    check(program).map_err(|why| refused(&why))
}

static BORN_CLOSED: OnceLock<bool> = OnceLock::new();

/// Look whether this process was closed to other programs of its user before it did anything. To be called
/// first of all, before Chatty closes itself.
#[allow(unsafe_code)]
pub fn look_at_birth() {
    BORN_CLOSED.get_or_init(|| {
        // SAFETY: PR_GET_DUMPABLE takes no arguments, and returns a plain number.
        let closed = matches!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0 | 2); // (2: only root could have its core dump; -1 is an error)
                                                                                                 // What the kernel does with it: the files of a closed process are not its user's. (Root can read every program.)
        let owner = crate::integrity::proc::metadata("/proc/self/stat").map(|info| info.uid());
        closed && owner.is_ok_and(|owner| owner != crate::hardening::euid())
    });
}

/// Whether it was: false if nobody looked.
pub fn born_closed() -> bool {
    BORN_CLOSED.get().copied().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sums() -> Sums {
        let code = |offset, length| Code { offset, length, hash: [offset as u8; 32] };
        Sums { file: (10_000, 1_700_000_000, 5), program: sha256(b"program"), code: vec![code(4096, 4096), code(8192, 1808)] }
    }

    #[test]
    fn what_root_wrote_down_is_read_back_and_nothing_else() {
        let text = sums().text();
        assert_eq!(Sums::parse(&text), Some(sums()));
        for end in 0..text.len() {
            // (all but a file that lost whole lines of code, which then has no hash for that code)
            assert!(Sums::parse(&text[..end]).is_none_or(|cut| cut.code.len() < 2), "{end}");
        }
        for (from, to) in
            [("file", "fill"), ("code 4096", "code -1"), ("code 4096 4096", "code 4096"), ("program ", "program 0"), ("\ncode", "\n\ncode")]
        {
            assert_eq!(Sums::parse(&text.replace(from, to)), None, "{to}");
        }
    }

    #[test]
    fn only_code_that_root_wrote_down_has_a_hash() {
        let sums = sums();
        assert!(sums.is(b"program") && !sums.is(b"Program"));
        assert_eq!(sums.code(4096, 4096), Some((4096, [0; 32])));
        assert_eq!(sums.code(8192, 4096), Some((1808, [0; 32])), "the end of the file, and zeros after it");
        for (offset, room) in [(0, 4096), (4096, 8192), (8192, 100), (1 << 40, 4096)] {
            assert_eq!(sums.code(offset, room), None, "{offset} {room}");
        }
    }

    #[test]
    fn hashes_that_others_can_change_do_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("chatty");
        std::fs::write(&program, "program").unwrap();
        let info = std::fs::metadata(&program).unwrap();
        std::fs::write(place(&program), Sums { file: which(&info), ..sums() }.text()).unwrap();
        std::fs::set_permissions(place(&program), Permissions::from_mode(0o666)).unwrap();
        assert!(Sums::of(&program).unwrap_err().contains("only root can change"));
        std::fs::set_permissions(place(&program), Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&program, Permissions::from_mode(0o755)).unwrap();
        if crate::hardening::euid() != 0 {
            assert!(Sums::of(&program).is_err(), "they are not root's");
            return;
        }
        assert!(Sums::of(&program).is_ok() && check(&program).is_err(), "everyone can read the program");
        std::fs::set_permissions(&program, Permissions::from_mode(0o711)).unwrap();
        assert_eq!(check(&program), Ok(()));
        std::fs::write(&program, "another program").unwrap();
        assert!(Sums::of(&program).unwrap_err().contains("another version") && check(&program).is_err());
    }
}
