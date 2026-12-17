// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Encrypted file sharing.
//!
//! A file travels as a series of [`FilePart`]s, each inside an ordinary
//! encrypted chat message, so padding, acknowledgements, delivery warnings and
//! re-keying all apply. [`OutgoingFile`] reads a file into parts; a
//! [`FileInbox`] checks the parts that arrive and saves the file.
//!
//! Whatever a friend sends is checked before it touches the disk: the name is
//! reduced to a plain file name in one folder, sizes and the number of parts
//! must add up, the file is written to a private temporary file (not kept in
//! memory) and only gets its name once its SHA-256 matches. Nothing is ever
//! overwritten, opened or made executable.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::client::Listener;
use crate::crypto::{constant_time_eq, random_bytes};
use crate::json::Value;
use crate::keystore::make_private_dir;
use crate::protocol::{blob, check_text, is_printable_char, Fields, ProtocolError};

/// File bytes per message: with the other fields (the longest name, every
/// character escaped, is 1.2 KB), fits the largest padding.
pub const CHUNK_SIZE: u64 = (crate::protocol::MAX_CIPHERTEXT - 4 * 1024) as u64;
pub const MAX_NAME: usize = 200;
/// What a part may claim; receivers have limits of their own ([`MAX_FILE_SIZE`]).
pub const MAX_WIRE_SIZE: u64 = 1 << 32;
/// The default limit for files sent and received.
pub const MAX_FILE_SIZE: u64 = 1 << 30;
/// Files each friend may be sending you at once.
pub const MAX_TRANSFERS: usize = 3;
/// Without a part for this long, an unfinished file is discarded.
pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);
/// Disk space never filled by received files.
pub const KEEP_FREE: u64 = 1 << 30;
/// Characters, and UTF-8 bytes (file systems allow 255).
const MAX_SAVED_NAME: usize = 120;
const MAX_SAVED_BYTES: usize = 200;
/// Windows refuses these in names.
const NOT_IN_NAMES: &[char] = &['<', '>', ':', '"', '|', '?', '*'];
/// Names Windows takes for devices, whatever the extension (Microsoft's
/// "Naming Files, Paths, and Namespaces"): writing to one would write to the
/// device. The superscript digits count too, and so do the console's own.
const DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "COM¹", "COM²", "COM³", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³",
];

/// A file cannot be sent or saved; the message says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileError(pub String);

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FileError {}

impl From<std::io::Error> for FileError {
    fn from(e: std::io::Error) -> Self {
        FileError(e.to_string())
    }
}

/// One chunk of a file, sent in order. Each part repeats what the whole
/// transfer is (`transfer` id, `name`, `size`, `count` of parts), and the
/// last one carries the SHA-256 `digest` of the whole file.
///
/// A part must have exactly the shape its `size` gives it, so a sender
/// cannot claim one size and send another amount of data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilePart {
    pub transfer: [u8; 16],
    pub name: String,
    pub size: u64,
    pub index: u64,
    pub count: u64,
    pub data: Vec<u8>,
    pub digest: Option<[u8; 32]>,
}

impl FilePart {
    pub fn last(&self) -> bool {
        self.index + 1 == self.count
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        check_text("name", &self.name, MAX_NAME, None)?;
        let range = |name: &str, v: u64, low: u64| {
            if v < low || v > MAX_WIRE_SIZE {
                return Err(ProtocolError::invalid(format!("{name}: expected integer in {low}..{MAX_WIRE_SIZE}")));
            }
            Ok(())
        };
        range("size", self.size, 1)?;
        range("index", self.index, 0)?;
        range("count", self.count, 1)?;
        if self.data.is_empty() || self.data.len() as u64 > CHUNK_SIZE {
            return Err(ProtocolError::invalid(format!("data: expected 1..{CHUNK_SIZE} bytes")));
        }
        if self.count != self.size.div_ceil(CHUNK_SIZE) {
            return Err(ProtocolError::invalid("the number of parts does not match the size"));
        }
        if self.index >= self.count {
            return Err(ProtocolError::invalid("part beyond the last one"));
        }
        if self.data.len() as u64 != CHUNK_SIZE.min(self.size - self.index * CHUNK_SIZE) {
            return Err(ProtocolError::invalid("part of the wrong size"));
        }
        if self.digest.is_some() != self.last() {
            return Err(ProtocolError::invalid("the last part, and only it, carries the digest"));
        }
        Ok(())
    }

    pub fn to_value(&self) -> Value {
        Value::object([
            ("transfer", blob(&self.transfer)),
            ("name", Value::str(&self.name)),
            ("size", Value::int(self.size)),
            ("index", Value::int(self.index)),
            ("count", Value::int(self.count)),
            ("digest", self.digest.map(|d| blob(&d)).unwrap_or(Value::Null)),
        ])
    }

    /// `data` travels after the fields, not among them (see `ChatBody::encode`).
    pub fn from_value(value: &Value, data: &[u8]) -> Result<FilePart, ProtocolError> {
        let f = Fields::new(value, &["transfer", "name", "size", "index", "count", "digest"], &[])?;
        let digest = match f.nullable("digest")? {
            None => None,
            Some(_) => Some(f.blob_exact::<32>("digest")?),
        };
        let part = FilePart {
            transfer: f.blob_exact("transfer")?,
            name: f.text("name", MAX_NAME, None)?,
            size: f.int("size", 1, MAX_WIRE_SIZE)?,
            index: f.int("index", 0, MAX_WIRE_SIZE)?,
            count: f.int("count", 1, MAX_WIRE_SIZE)?,
            data: data.to_vec(),
            digest,
        };
        part.validate()?;
        Ok(part)
    }
}

/// `(stem, suffix)` as Python's `pathlib` splits a file name: the suffix is the
/// last `.ext`, if the dot is neither first nor last.
fn split_suffix(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 && i < name.len() - 1 => name.split_at(i),
        _ => (name, ""),
    }
}

/// The name to save a file under, whatever name a friend sent.
///
/// Only the last component of a path is kept, so it stays in the folder
/// it is saved to. Control and format characters (which could hide the
/// real extension) are dropped, and so are leading dots (hidden files,
/// ".."), trailing dots and spaces, and characters Windows refuses. Long
/// names are shortened, keeping the extension.
pub fn safe_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = last.chars().filter(|&c| is_printable_char(c) && !NOT_IN_NAMES.contains(&c)).collect();
    let name = cleaned.trim_matches([' ', '.']);
    let (stem, mut suffix) = split_suffix(name);
    if suffix.chars().count() > 16 {
        suffix = ""; // not an extension worth keeping
    }
    let mut stem: String = if suffix.is_empty() { name.to_owned() } else { stem.to_owned() };
    while stem.chars().count() + suffix.chars().count() > MAX_SAVED_NAME || stem.len() + suffix.len() > MAX_SAVED_BYTES {
        stem.pop();
    }
    let mut stem = stem.trim_end_matches([' ', '.']).to_owned();
    if stem.is_empty() {
        stem = "file".into();
    }
    // Windows ignores spaces at the end of a device's name: "CON .txt" is CON too.
    let first = stem.split('.').next().unwrap_or("").trim_end_matches(' ').to_uppercase();
    if DEVICES.contains(&first.as_str()) {
        stem.insert(0, '_');
    }
    stem + suffix
}

pub fn human_size(size: u64) -> String {
    if size < 1024 {
        return format!("{size} bytes");
    }
    let mut value = size as f64;
    for unit in ["KB", "MB", "GB"] {
        value /= 1024.0;
        if value < 1024.0 || unit == "GB" {
            return format!("{value:.1} {unit}");
        }
    }
    unreachable!()
}

pub fn file_saved(name: &str, size: u64, path: &Path) -> String {
    format!("sent {name} ({}) → saved to {}", human_size(size), path.display())
}

// --- sending ------------------------------------------------------------------------------

/// A file you are about to send: checked first, then read part by part.
#[derive(Clone, Debug)]
pub struct OutgoingFile {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
}

impl OutgoingFile {
    pub fn open(path: &Path, max_size: u64) -> Result<OutgoingFile, FileError> {
        let info = fs::metadata(path).map_err(|e| FileError(format!("cannot read {}: {}", path.display(), io_reason(&e))))?;
        if !info.is_file() {
            return Err(FileError(format!("{} is not a file", path.display())));
        }
        if info.len() == 0 {
            return Err(FileError(format!("{} is empty", path.display())));
        }
        let name = safe_name(&path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
        if info.len() > max_size {
            return Err(FileError(format!("{name} is {}; you can send files up to {}", human_size(info.len()), human_size(max_size))));
        }
        Ok(OutgoingFile { path: path.to_owned(), name, size: info.len() })
    }

    /// The file's parts, read as they are sent: the file is never all in memory.
    pub fn parts(&self) -> Result<PartReader, FileError> {
        let file = File::open(&self.path).map_err(|e| FileError(format!("cannot read {}: {}", self.path.display(), io_reason(&e))))?;
        Ok(PartReader {
            file,
            name: self.name.clone(),
            size: self.size,
            transfer: random_bytes(),
            index: 0,
            count: self.size.div_ceil(CHUNK_SIZE),
            digest: Sha256::new(),
        })
    }
}

/// The OS's reason for an error, without Rust's "(os error N)".
pub fn io_reason(e: &std::io::Error) -> String {
    let text = e.to_string();
    match text.find(" (os error") {
        Some(i) => text[..i].to_owned(),
        None => text,
    }
}

/// Reads a file's parts one at a time (unbuffered: a file that changes while it is sent is noticed).
pub struct PartReader {
    file: File,
    name: String,
    size: u64,
    transfer: [u8; 16],
    index: u64,
    count: u64,
    digest: Sha256,
}

impl Iterator for PartReader {
    type Item = Result<FilePart, FileError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.count {
            return None;
        }
        let want = CHUNK_SIZE.min(self.size - self.index * CHUNK_SIZE) as usize;
        let mut data = vec![0u8; want];
        let mut got = 0;
        while got < want {
            match self.file.read(&mut data[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    self.index = self.count;
                    return Some(Err(e.into()));
                }
            }
        }
        if got != want {
            self.index = self.count;
            return Some(Err(FileError(format!("{} changed while it was being sent", self.name))));
        }
        self.digest.update(&data);
        let last = self.index + 1 == self.count;
        let part = FilePart {
            transfer: self.transfer,
            name: self.name.clone(),
            size: self.size,
            index: self.index,
            count: self.count,
            data,
            digest: if last { Some(self.digest.clone().finalize().into()) } else { None },
        };
        self.index += 1;
        Some(Ok(part))
    }
}

// --- receiving ------------------------------------------------------------------------------

/// A file being received: its first part says what it is.
struct Transfer {
    sender: String,
    id: [u8; 16],
    first_name: String,
    size: u64,
    count: u64,
    /// Until the file is saved: then it has its name.
    temp: Option<tempfile::NamedTempFile>,
    digest: Sha256,
    received: u64,
    deadline: Instant,
}

impl Transfer {
    fn name(&self) -> String {
        safe_name(&self.first_name)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct InboxLimits {
    pub max_size: u64,
    pub max_transfers: usize,
    pub timeout: Duration,
    pub keep_free: u64,
}

impl Default for InboxLimits {
    fn default() -> Self {
        InboxLimits { max_size: MAX_FILE_SIZE, max_transfers: MAX_TRANSFERS, timeout: TRANSFER_TIMEOUT, keep_free: KEEP_FREE }
    }
}

/// Saves the files friends send into `folder` (made, private, at the first one).
///
/// Call `receive` only with parts from verified contacts; it tells the
/// listener about every file saved (`on_file`) or refused. At most
/// `max_transfers` files per friend are received at once, none larger than
/// `max_size` or leaving less than `keep_free` bytes free on the disk, and an
/// unfinished one is discarded after `timeout` without a new part.
pub struct FileInbox {
    folder: PathBuf,
    listener: Arc<dyn Listener>,
    limits: InboxLimits,
    transfers: Vec<Transfer>,
}

impl FileInbox {
    pub fn new(folder: impl Into<PathBuf>, listener: Arc<dyn Listener>, limits: InboxLimits) -> FileInbox {
        FileInbox { folder: folder.into(), listener, limits, transfers: Vec::new() }
    }

    fn find(&self, sender: &str, id: &[u8; 16]) -> Option<usize> {
        self.transfers.iter().position(|t| t.sender == sender && t.id == *id)
    }

    pub fn receive(&mut self, sender: &str, part: &FilePart, group: Option<&str>) {
        let index = match self.find(sender, &part.transfer) {
            Some(index) => index,
            None if part.index > 0 => return, // the rest of a file refused (and reported) or discarded before
            None => match self.start(sender, part) {
                Ok(transfer) => {
                    self.transfers.push(transfer);
                    self.transfers.len() - 1
                }
                Err(e) => {
                    self.refused(sender, &safe_name(&part.name), &e.0);
                    return;
                }
            },
        };
        match self.add(index, part) {
            Ok(None) => {}
            Ok(Some(path)) => {
                let transfer = self.transfers.remove(index);
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                self.listener.on_file(&transfer.sender, &name, transfer.size, &path, group);
            }
            Err(e) => self.drop_transfer(index, &e.0),
        }
    }

    /// Discard the unfinished files of `sender` (or everyone's), saying why.
    pub fn discard(&mut self, reason: &str, sender: Option<&str>) {
        while let Some(index) = self.transfers.iter().position(|t| sender.is_none_or(|s| s == t.sender)) {
            self.drop_transfer(index, reason);
        }
    }

    /// When the next unfinished file runs out of time.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.transfers.iter().map(|t| t.deadline).min()
    }

    /// Discard the unfinished files whose time ran out.
    pub fn expire(&mut self, now: Instant) {
        let reason = format!("nothing more arrived for {} s", fmt_seconds(self.limits.timeout));
        while let Some(index) = self.transfers.iter().position(|t| t.deadline <= now) {
            self.drop_transfer(index, &reason);
        }
    }

    fn start(&self, sender: &str, part: &FilePart) -> Result<Transfer, FileError> {
        if part.size > self.limits.max_size {
            return Err(FileError(format!(
                "it is {}, more than the {} you accept",
                human_size(part.size),
                human_size(self.limits.max_size)
            )));
        }
        if self.transfers.iter().filter(|t| t.sender == sender).count() >= self.limits.max_transfers {
            return Err(FileError(format!("{sender} is already sending you {} files", self.limits.max_transfers)));
        }
        make_private_dir(&self.folder)?;
        let free = fs4::available_space(&self.folder)?;
        if part.size.saturating_add(self.limits.keep_free) > free {
            return Err(FileError(format!(
                "only {} of disk space is free, and {} is kept free",
                human_size(free),
                human_size(self.limits.keep_free)
            )));
        }
        // Readable only by you (0600), in the folder the file will be saved in.
        let temp = tempfile::Builder::new().prefix(".chatty-").suffix(".part").tempfile_in(&self.folder)?;
        Ok(Transfer {
            sender: sender.to_owned(),
            id: part.transfer,
            first_name: part.name.clone(),
            size: part.size,
            count: part.count,
            temp: Some(temp),
            digest: Sha256::new(),
            received: 0,
            deadline: Instant::now() + self.limits.timeout,
        })
    }

    /// Write one part; returns where the file was saved after the last part.
    fn add(&mut self, index: usize, part: &FilePart) -> Result<Option<PathBuf>, FileError> {
        let timeout = self.limits.timeout;
        let transfer = &mut self.transfers[index];
        if part.name != transfer.first_name || part.size != transfer.size || part.count != transfer.count {
            return Err(FileError("its parts do not belong together".into()));
        }
        if part.index != transfer.received {
            return Err(FileError("a part of it is missing".into()));
        }
        let Some(temp) = transfer.temp.as_mut() else {
            return Err(FileError("it was saved already".into()));
        };
        temp.as_file_mut().write_all(&part.data)?;
        transfer.digest.update(&part.data);
        transfer.received += 1;
        transfer.deadline = Instant::now() + timeout;
        if !part.last() {
            return Ok(None);
        }
        temp.as_file_mut().sync_all()?;
        let digest: [u8; 32] = transfer.digest.clone().finalize().into();
        if !part.digest.is_some_and(|d| constant_time_eq(&d, &digest)) {
            return Err(FileError("it was damaged on the way (its checksum does not match)".into()));
        }
        let name = transfer.name();
        let path = self.reserve(&name)?;
        let temp = self.transfers[index].temp.take().expect("checked above");
        // Renamed over the reserved (empty) name: the file only gets its name now.
        if let Err(e) = temp.persist(&path) {
            let _ = fs::remove_file(&path);
            return Err(e.error.into());
        }
        Ok(Some(path))
    }

    /// A new, empty file named `name` or "stem (n).ext": never one that exists.
    fn reserve(&self, name: &str) -> Result<PathBuf, FileError> {
        let (stem, suffix) = split_suffix(name);
        for n in 0..1000 {
            let path = self.folder.join(if n == 0 { name.to_owned() } else { format!("{stem} ({n}){suffix}") });
            if fs::symlink_metadata(&path).is_ok() {
                continue; // anything in the way, a symlink to nowhere included, is left alone
            }
            let mut options = OpenOptions::new();
            options.write(true).create_new(true); // also refuses to follow a symlink
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            match options.open(&path) {
                Ok(_) => return Ok(path),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(FileError(format!("there are too many files named {name} already")))
    }

    fn drop_transfer(&mut self, index: usize, reason: &str) {
        let transfer = self.transfers.remove(index); // its temporary file is deleted as it drops
        let name = transfer.name();
        let sender = transfer.sender.clone();
        drop(transfer);
        self.refused(&sender, &name, reason);
    }

    fn refused(&self, sender: &str, name: &str, reason: &str) {
        self.listener.on_notice(&format!("did not save {name} from {sender}: {reason}"));
    }
}

/// Seconds as Python's `{:g}` showed them: `60`, `0.5`.
pub fn fmt_seconds(d: Duration) -> String {
    let s = d.as_secs_f64();
    if s.fract() == 0.0 {
        format!("{}", s as u64)
    } else {
        let text = format!("{s:.3}");
        text.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::chats::{pad, ChatBody};
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct Recorder {
        pub notices: Mutex<Vec<String>>,
        pub files: Mutex<Vec<(String, String, u64, PathBuf, Option<String>)>>,
    }

    impl Listener for Recorder {
        fn on_message(&self, _: &str, _: &str, _: Option<&str>) {}
        fn on_notice(&self, text: &str) {
            self.notices.lock().unwrap().push(text.to_owned());
        }
        fn on_file(&self, sender: &str, name: &str, size: u64, path: &Path, group: Option<&str>) {
            self.files.lock().unwrap().push((sender.into(), name.into(), size, path.into(), group.map(Into::into)));
        }
    }

    /// File sizes that make this many parts.
    const TWO_PARTS: usize = CHUNK_SIZE as usize + 10_000;
    const THREE_PARTS: usize = 2 * CHUNK_SIZE as usize + 10_000;

    fn parts_of(data: &[u8], name: &str) -> Vec<FilePart> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        fs::write(&path, data).unwrap();
        OutgoingFile::open(&path, MAX_FILE_SIZE).unwrap().parts().unwrap().map(Result::unwrap).collect()
    }

    fn make_inbox(limits: InboxLimits) -> (tempfile::TempDir, Arc<Recorder>, FileInbox) {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Arc::new(Recorder::default());
        let inbox = FileInbox::new(dir.path().join("in"), recorder.clone(), InboxLimits { keep_free: 0, ..limits });
        (dir, recorder, inbox)
    }

    fn folder_names(dir: &tempfile::TempDir) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir.path().join("in"))
            .map(|r| r.map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        names.sort();
        names
    }

    #[test]
    fn a_file_part_travels_in_a_chat_body_within_the_largest_padding() {
        let data = vec![0xffu8; CHUNK_SIZE as usize + 5];
        let parts = parts_of(&data, "big.bin");
        let mut long = parts[0].clone();
        long.name = "😀".repeat(MAX_NAME);
        let body = ChatBody::file(long, Some(&"g".repeat(32))).unwrap();
        let encoded = body.encode().unwrap();
        assert!(pad(&encoded).is_ok());
        assert_eq!(ChatBody::decode(&encoded).unwrap(), body);
    }

    #[test]
    fn file_parts_that_lie_about_their_shape_are_refused() {
        let parts = parts_of(&vec![1u8; THREE_PARTS], "x.bin");
        assert_eq!(parts.len(), 3);
        for change in [
            |p: &mut FilePart| p.count += 1,
            |p: &mut FilePart| p.index = 3,
            |p: &mut FilePart| p.data.push(0),
            |p: &mut FilePart| p.digest = Some([0; 32]),
            |p: &mut FilePart| p.size = 0,
            |p: &mut FilePart| p.name = "a\nb".into(),
        ] {
            let mut bad = parts[0].clone();
            change(&mut bad);
            assert!(bad.validate().is_err());
        }
        let mut last = parts[2].clone();
        last.digest = None;
        assert!(last.validate().is_err());
    }

    #[test]
    fn file_names_are_neutralised() {
        let cases = [
            ("../../etc/passwd", "passwd"),
            ("..\\..\\x.bat", "x.bat"),
            (".bashrc", "bashrc"),
            ("..", "file"),
            ("", "file"),
            ("evil\u{202e}gpj.exe", "evilgpj.exe"),
            ("a\x1b[31m.txt", "a[31m.txt"),
            ("what?<>.txt", "what.txt"),
            ("CON.txt", "_CON.txt"),
            ("nul", "_nul"),
            ("CON .txt", "_CON.txt"),
            ("aux  .tar.gz", "_aux  .tar.gz"),
            ("conin$.log", "_conin$.log"),
            ("COM¹.txt", "_COM¹.txt"),
            ("lpt0", "_lpt0"),
            ("COM10.txt", "COM10.txt"),
            ("console.txt", "console.txt"),
            ("trailing. . ", "trailing"),
            ("photo.jpg", "photo.jpg"),
        ];
        for (sent, saved) in cases {
            assert_eq!(safe_name(sent), saved, "{sent:?}");
        }
        let long = format!("{}.tar.gz", "a".repeat(300));
        let short = safe_name(&long);
        assert!(short.ends_with(".gz") && short.chars().count() <= MAX_SAVED_NAME);
        let wide = safe_name(&format!("{}.txt", "ñ".repeat(150)));
        assert!(wide.len() <= MAX_SAVED_BYTES && wide.ends_with(".txt"));
        assert_eq!(safe_name(&format!("x.{}", "e".repeat(20))), format!("x.{}", "e".repeat(20)));
    }

    #[test]
    fn sizes_are_shown_for_people() {
        assert_eq!(human_size(5), "5 bytes");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(25 << 20), "25.0 MB");
        assert_eq!(human_size(3 << 40), "3072.0 GB");
        assert_eq!(fmt_seconds(Duration::from_secs(60)), "60");
        assert_eq!(fmt_seconds(Duration::from_millis(500)), "0.5");
    }

    #[tokio::test]
    async fn a_whole_file_is_saved_privately_and_never_replaces_another() {
        let (dir, recorder, mut inbox) = make_inbox(InboxLimits::default());
        let data: Vec<u8> = (0..50_000u32).map(|i| i as u8).collect();
        for _ in 0..2 {
            for part in parts_of(&data, "photo.jpg") {
                inbox.receive("bob", &part, Some("friends"));
            }
        }
        let files = recorder.files.lock().unwrap().clone();
        assert_eq!(files.len(), 2);
        assert_eq!(fs::read(&files[0].3).unwrap(), data);
        assert_eq!(files[1].1, "photo (1).jpg");
        assert_eq!(files[0].4.as_deref(), Some("friends"));
        assert_eq!(folder_names(&dir), ["photo (1).jpg", "photo.jpg"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&files[0].3).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(dir.path().join("in")).unwrap().permissions().mode() & 0o777, 0o700);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_in_the_way_is_not_followed() {
        let (dir, recorder, mut inbox) = make_inbox(InboxLimits::default());
        fs::create_dir(dir.path().join("in")).unwrap();
        let target = dir.path().join("target");
        std::os::unix::fs::symlink(&target, dir.path().join("in").join("a.txt")).unwrap();
        for part in parts_of(b"hello", "a.txt") {
            inbox.receive("bob", &part, None);
        }
        assert!(!target.exists());
        assert_eq!(recorder.files.lock().unwrap()[0].1, "a (1).txt");
    }

    #[tokio::test]
    async fn refusals_leave_nothing_behind() {
        let (dir, recorder, mut inbox) = make_inbox(InboxLimits { max_size: 1000, ..InboxLimits::default() });
        for part in parts_of(&vec![1; 2000], "big.bin") {
            inbox.receive("bob", &part, None);
        }
        assert!(recorder.notices.lock().unwrap()[0].contains("more than the 1000 bytes you accept"));
        assert!(folder_names(&dir).is_empty());

        let (dir, recorder, mut inbox) = make_inbox(InboxLimits::default());
        let mut parts = parts_of(&vec![2; THREE_PARTS], "a.bin");
        parts[2].digest = Some([0; 32]);
        for part in &parts {
            inbox.receive("bob", part, None);
        }
        assert!(recorder.notices.lock().unwrap()[0].contains("checksum"));
        assert!(folder_names(&dir).is_empty());

        let (dir, recorder, mut inbox) = make_inbox(InboxLimits::default());
        let parts = parts_of(&vec![3; THREE_PARTS], "b.bin");
        inbox.receive("bob", &parts[0], None);
        inbox.receive("bob", &parts[2], None); // one missing
        inbox.receive("bob", &parts[1], None); // after the refusal: ignored
        assert_eq!(recorder.notices.lock().unwrap().len(), 1);
        assert!(recorder.notices.lock().unwrap()[0].contains("missing"));
        assert!(folder_names(&dir).is_empty());

        let (_dir, recorder, mut inbox) = make_inbox(InboxLimits::default());
        let mut parts = parts_of(&vec![3; THREE_PARTS], "c.bin");
        parts[1].name = "other.bin".into();
        for part in &parts {
            inbox.receive("bob", part, None);
        }
        assert!(recorder.notices.lock().unwrap()[0].contains("do not belong together"));
    }

    #[tokio::test]
    async fn a_full_disk_and_too_many_transfers_are_refused() {
        let (_dir, recorder, mut inbox) = make_inbox(InboxLimits::default());
        inbox.limits.keep_free = u64::MAX / 2;
        inbox.receive("bob", &parts_of(b"x", "x")[0], None);
        assert!(recorder.notices.lock().unwrap()[0].contains("disk space"));

        let (_dir, recorder, mut inbox) = make_inbox(InboxLimits::default());
        for i in 0..4 {
            inbox.receive("bob", &parts_of(&vec![1; TWO_PARTS], &format!("{i}.bin"))[0], None);
        }
        inbox.receive("carol", &parts_of(&vec![1; TWO_PARTS], "c.bin")[0], None);
        let notices = recorder.notices.lock().unwrap().clone();
        assert_eq!(notices.len(), 1);
        assert!(notices[0].contains("already sending you 3 files"));
    }

    #[tokio::test]
    async fn unfinished_files_are_discarded_after_a_while_or_when_asked() {
        let (dir, recorder, mut inbox) = make_inbox(InboxLimits { timeout: Duration::from_millis(100), ..InboxLimits::default() });
        let parts = parts_of(&vec![1; TWO_PARTS], "a.bin");
        inbox.receive("bob", &parts[0], None);
        inbox.receive("carol", &parts_of(&vec![1; TWO_PARTS], "b.bin")[0], None);
        assert_eq!(folder_names(&dir).len(), 2); // the private temporary files
        inbox.expire(Instant::now());
        assert!(recorder.notices.lock().unwrap().is_empty());
        inbox.discard("bob was removed", Some("bob"));
        assert!(recorder.notices.lock().unwrap()[0].contains("bob was removed"));
        tokio::time::sleep(Duration::from_millis(150)).await;
        inbox.expire(Instant::now());
        assert!(recorder.notices.lock().unwrap()[1].contains("nothing more arrived for 0.1 s"));
        assert!(folder_names(&dir).is_empty());
        assert!(inbox.next_deadline().is_none());
    }

    #[test]
    fn only_files_within_the_limit_are_sent_and_changes_are_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.bin");
        fs::write(&path, vec![1; 100]).unwrap();
        assert!(OutgoingFile::open(&path, 99).unwrap_err().0.contains("you can send files up to"));
        assert!(OutgoingFile::open(dir.path(), 99).unwrap_err().0.contains("not a file"));
        assert!(OutgoingFile::open(&dir.path().join("nope"), 99).unwrap_err().0.contains("cannot read"));
        fs::write(&path, vec![1; THREE_PARTS]).unwrap();
        let outgoing = OutgoingFile::open(&path, MAX_FILE_SIZE).unwrap();
        let mut parts = outgoing.parts().unwrap();
        assert!(parts.next().unwrap().is_ok());
        fs::write(&path, vec![1; 10]).unwrap(); // shrinks while it is sent
        assert!(parts.next().unwrap().unwrap_err().0.contains("changed while"));
        assert!(parts.next().is_none());
        fs::write(&path, b"").unwrap();
        assert!(OutgoingFile::open(&path, 99).unwrap_err().0.contains("empty"));
    }
}
