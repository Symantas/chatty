// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Encrypted file sharing.
//!
//! A file travels as a series of [`FilePart`]s, each inside an ordinary
//! encrypted chat message, so padding, acknowledgements, delivery warnings and
//! re-keying all apply. [`OutgoingFile`] reads a file into parts, a photo
//! without what it says about you ([`crate::clean`]); a [`FileInbox`] checks
//! the parts that arrive and saves the file.
//!
//! Whatever a friend sends is checked before it touches the disk: the name is
//! reduced to a plain file name in one folder, sizes and the number of parts
//! must add up, the file is written to a private temporary file (not kept in
//! memory) and only gets its name once its SHA-256 matches. Nothing is ever
//! overwritten, opened or made executable.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::clean::{self, Kind};
use crate::client::Listener;
use crate::crypto::{constant_time_eq, random_bytes};
use crate::json::Value;
use crate::keystore::make_private_dir;
use crate::protocol::{blob, check_text, is_printable_char, Fields, ProtocolError};

/// File bytes per message: with the other fields (the longest name, every
/// character escaped, is 1.2 KB), fits the largest padding.
pub const CHUNK_SIZE: u64 = (crate::protocol::MAX_CIPHERTEXT - 4 * 1024) as u64;
pub const MAX_NAME: usize = 200;
/// Photos are cleaned in memory: larger ones are not.
pub const MAX_PHOTO: u64 = 100 << 20;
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

/// Extensions that run something when the file is opened (programs, scripts,
/// shortcuts, installers, disk images, documents with macros) on Windows,
/// macOS or Linux desktops. A received file with one gets `_` appended, so a
/// double-click opens nothing; the user renames it on purpose if they trust it.
const DANGEROUS_EXTENSIONS: &[&str] = &[
    // Windows programs, scripts and installers
    "exe",
    "com",
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "psd1",
    "ps1xml",
    "psc1",
    "vbs",
    "vbe",
    "vb",
    "msh",
    "msh1",
    "msh2",
    "mshxml",
    "msh1xml",
    "msh2xml",
    "ps2",
    "ps2xml",
    "psc2",
    "sct",
    "wsc",
    "msu",
    "dll",
    "ocx",
    "sys",
    "js",
    "jse",
    "wsf",
    "wsh",
    "ws",
    "hta",
    "msi",
    "msp",
    "mst",
    "msc",
    "cpl",
    "scr",
    "pif",
    "reg",
    "jar",
    "chm",
    "hlp",
    "gadget",
    "xll",
    "xbap",
    "appx",
    "appxbundle",
    "msix",
    "msixbundle",
    "appinstaller",
    "diagcab",
    "diagcfg",
    "diagpkg",
    "vsto",
    "theme",
    "themepack",
    "deskthemepack",
    "msstyles",
    "inf",
    // Windows shortcuts and shell files that act when shown or opened
    "lnk",
    "url",
    "scf",
    "library-ms",
    "searchconnector-ms",
    "search-ms",
    "website",
    "settingcontent-ms",
    "application",
    "appref-ms",
    // macOS
    "terminal",
    "command",
    "tool",
    "fileloc",
    "inetloc",
    "webloc",
    "pkg",
    "mpkg",
    "dmg",
    "app",
    "scpt",
    "applescript",
    "workflow",
    "action",
    "prefpane",
    "mobileconfig", // settings that can send all your traffic elsewhere
    // Linux desktops and shells
    "desktop",
    "sh",
    "bash",
    "zsh",
    "csh",
    "run",
    "appimage",
    "deb",
    "rpm",
    "snap",
    "flatpak",
    "flatpakref",
    "flatpakrepo",
    "ksh",
    "fish",
    // disk images, which open as a drive (and once escaped the mark of the web)
    "iso",
    "img",
    "vhd",
    "vhdx",
    // Office documents with macros
    "docm",
    "dotm",
    "xlsm",
    "xltm",
    "xlam",
    "pptm",
    "potm",
    "ppam",
    "ppsm",
    "sldm",
    // older Office documents, whose name does not say if they have macros, and databases
    "doc",
    "dot",
    "xls",
    "xlt",
    "xla",
    "xlsb",
    "ppt",
    "pot",
    "pps",
    "ppa",
    "pub",
    "mdb",
    "mde",
    "accdb",
    "accde",
    "accdr",
    // documents that can hold programs, or fetch data and commands
    "one",
    "onepkg",
    "iqy",
    "slk",
    "rdp",
    // scripts and programs for what is often installed: Python, Ruby, Perl, Java
    "pyw",
    "pyc",
    "pyz",
    "pyzw",
    "py",
    "rb",
    "pl",
    "jnlp",
    // pages and pictures that can run scripts, in your browser, as a file of yours
    "html",
    "htm",
    "xhtml",
    "xht",
    "shtml",
    "mht",
    "mhtml",
    "svg",
    "svgz",
];

/// Names that Windows Explorer acts on by themselves in a folder.
const SPECIAL_NAMES: &[&str] = &["desktop.ini", "autorun.inf", "folder.htt", "thumbs.db"];

/// Fillers that are visible to software but show as nothing (Unicode's
/// Default_Ignorable_Code_Point, plus blank Braille and the Hangul fillers):
/// they could make two different names look the same, or a name look empty.
fn invisible(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x061C | 0x115F..=0x1160 | 0x17B4..=0x17B5 | 0x180B..=0x180F | 0x200B..=0x200F | 0x202A..=0x202E
        | 0x2060..=0x206F | 0x2800 | 0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFF8 | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

/// A received file's name, made safe to save, and whether its type was changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeName {
    pub name: String,
    /// `_` was added to the name because it would have run something when
    /// opened (or is a name Windows acts on): worth telling the user.
    pub neutralised: bool,
}

/// The name to save a received file under, whatever name a friend sent
/// (see [`clean_name`]); also defuses names that would run something when
/// opened: `setup.exe` is saved as `setup.exe_`, `desktop.ini` as `_desktop.ini`.
pub fn safe_name(name: &str) -> String {
    safe_name_checked(name).name
}

/// [`safe_name`], saying whether the name was neutralised.
pub fn safe_name_checked(name: &str) -> SafeName {
    let mut name = clean_name(name);
    let mut neutralised = false;
    if SPECIAL_NAMES.contains(&name.to_lowercase().as_str()) {
        name.insert(0, '_');
        neutralised = true;
    }
    let (_, suffix) = split_suffix(&name);
    let extension = suffix.trim_start_matches('.').to_lowercase();
    if DANGEROUS_EXTENSIONS.contains(&extension.as_str()) {
        name.push('_');
        neutralised = true;
    }
    SafeName { name, neutralised }
}

/// A file name reduced to something plain.
///
/// Only the last component of a path is kept, so it stays in the folder it is
/// saved to. The name is normalised (NFC, so the same name always has the same
/// bytes); control, format and invisible characters (which could hide the real
/// extension or make two names look alike) are dropped, and every run of
/// spaces becomes one (`invoice.pdf          .exe` shows its `.exe`). Also
/// dropped: leading dots (hidden files, ".."), trailing dots and spaces, and
/// characters Windows refuses. A leading `-` (an option to a command) gets a
/// `_` before it; long names are shortened, keeping the extension; Windows'
/// device names get a `_` before them.
pub fn clean_name(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut cleaned = String::new();
    for c in last.nfc() {
        let c = if c.is_whitespace() { ' ' } else { c };
        if !is_printable_char(c) || NOT_IN_NAMES.contains(&c) || invisible(c) || (c == ' ' && cleaned.ends_with(' ')) {
            continue;
        }
        cleaned.push(c);
    }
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
    if is_device(&stem) || stem.starts_with('-') {
        stem.insert(0, '_');
    }
    stem + suffix
}

/// Whether Windows takes `name` for a device. It ignores spaces at the end of a device's name: "CON .txt" is CON too.
pub(crate) fn is_device(name: &str) -> bool {
    let first = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_uppercase();
    DEVICES.contains(&first.as_str())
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
///
/// [`OutgoingFile::for_sending`] is how the chat makes one.
#[derive(Clone)]
pub struct OutgoingFile {
    pub path: PathBuf,
    /// The name your friend gets.
    pub name: String,
    pub size: u64,
    /// It was a photo, and what it said about you is gone. Otherwise the file goes out as it is.
    pub cleaned: bool,
    content: Content,
}

/// What is sent comes from the file that was checked, even if another takes its place meanwhile.
#[derive(Clone)]
enum Content {
    /// The file, opened once, for all who get it.
    File(Arc<File>),
    /// A photo, cleaned.
    Memory(Arc<Vec<u8>>),
    /// Either, in the part of Chatty that handles files.
    Elsewhere(Arc<dyn ReadsAt>),
}

/// What gives the bytes of a file from an offset on: at least one, unless it ends there.
pub trait ReadsAt: Send + Sync {
    fn read_at(&self, data: &mut [u8], offset: u64) -> std::io::Result<usize>;
}

/// Makes ready the files that you send.
pub trait Prepares: Send + Sync {
    /// See [`OutgoingFile::for_sending`].
    fn for_sending(&self, path: &Path, max_size: u64, insist: bool) -> Result<OutgoingFile, FileError>;
}

/// In this process.
pub struct PreparesHere;

impl Prepares for PreparesHere {
    fn for_sending(&self, path: &Path, max_size: u64, insist: bool) -> Result<OutgoingFile, FileError> {
        OutgoingFile::for_sending(path, max_size, insist)
    }
}

/// What a file is, to be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// A photo, cleaned: its new size.
    Cleaned(Kind, u64),
    NoPhoto,
    TooLarge,
    Unreadable,
}

/// Look at `file`, of `size` bytes, and clean it if it is a photo that can be.
pub fn look_at(file: &File, size: u64) -> std::io::Result<(Look, Option<Vec<u8>>)> {
    let read = |length: usize| {
        let mut data = vec![0; length];
        let got = fill(&mut data, 0, |rest, at| read_file_at(file, rest, at))?;
        data.truncate(got);
        Ok::<_, std::io::Error>(data)
    };
    let Some(kind) = Kind::of(&read(clean::KIND_BYTES)?) else { return Ok((Look::NoPhoto, None)) };
    if size > MAX_PHOTO {
        return Ok((Look::TooLarge, None));
    }
    Ok(match clean::clean(kind, &read(size as usize)?) {
        Ok(photo) => (Look::Cleaned(kind, photo.len() as u64), Some(photo)),
        Err(clean::Unreadable) => (Look::Unreadable, None),
    })
}

/// Open the file at `path` to send it, with its size.
pub fn open_to_send(path: &Path) -> Result<(File, u64), FileError> {
    let cannot_read = |e: std::io::Error| cannot_read(path, &e);
    let check = |info: fs::Metadata| {
        if info.is_file() {
            Ok(info.len())
        } else {
            Err(FileError(format!("{} is not a file", path.display())))
        }
    };
    check(fs::metadata(path).map_err(cannot_read)?)?; // opening something else could wait forever
    let file = File::open(path).map_err(cannot_read)?;
    let size = check(file.metadata().map_err(cannot_read)?)?;
    if size == 0 {
        return Err(FileError(format!("{} is empty", path.display())));
    }
    Ok((file, size))
}

fn cannot_read(path: &Path, e: &std::io::Error) -> FileError {
    FileError(format!("cannot read {}: {}", path.display(), io_reason(e)))
}

impl fmt::Debug for OutgoingFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let OutgoingFile { path, name, size, cleaned, content: _ } = self;
        f.debug_struct("OutgoingFile")
            .field("path", path)
            .field("name", name)
            .field("size", size)
            .field("cleaned", cleaned)
            .finish_non_exhaustive()
    }
}

impl OutgoingFile {
    /// The file as you want a friend to get it: a photo cleaned (see
    /// [`crate::clean`]), under a name that says nothing (`photo.jpg`).
    ///
    /// Any other file is refused, since nobody knows what it says about you,
    /// unless you `insist`. Then it goes out as it is, but still under a name
    /// that says nothing (`file.pdf`). A photo is cleaned even then, if it can be.
    pub fn for_sending(path: &Path, max_size: u64, insist: bool) -> Result<OutgoingFile, FileError> {
        let (file, size) = open_to_send(path)?;
        let outgoing = Self::of(path, size, max_size, Content::File(Arc::new(file)))?;
        let Content::File(file) = &outgoing.content else { unreachable!("made here") };
        let (look, photo) = look_at(file, size).map_err(|e| cannot_read(path, &e))?;
        outgoing.seen(look, photo.map(|photo| Content::Memory(Arc::new(photo))), insist)
    }

    /// The same for a file that another part of Chatty opened, looked at and reads.
    pub fn from_elsewhere(
        path: &Path,
        size: u64,
        max_size: u64,
        insist: bool,
        look: impl FnOnce() -> std::io::Result<Look>,
        reads: Arc<dyn ReadsAt>,
    ) -> Result<OutgoingFile, FileError> {
        let outgoing = Self::of(path, size, max_size, Content::Elsewhere(reads))?;
        let look = look().map_err(|e| cannot_read(path, &e))?;
        outgoing.seen(look, None, insist)
    }

    /// The file as it is, under its own name.
    pub fn open(path: &Path, max_size: u64) -> Result<OutgoingFile, FileError> {
        let (file, size) = open_to_send(path)?;
        Self::of(path, size, max_size, Content::File(Arc::new(file)))
    }

    fn of(path: &Path, size: u64, max_size: u64, content: Content) -> Result<OutgoingFile, FileError> {
        let name = clean_name(&path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
        if size > max_size {
            return Err(FileError(format!("{name} is {}; you can send files up to {}", human_size(size), human_size(max_size))));
        }
        Ok(OutgoingFile { path: path.to_owned(), name, size, cleaned: false, content })
    }

    /// Name it after what it is, if it may go. `photo`: what is sent instead, if that is not in `content` already.
    fn seen(mut self, look: Look, photo: Option<Content>, insist: bool) -> Result<OutgoingFile, FileError> {
        let refused = match look {
            Look::Cleaned(kind, size) => {
                self.name = format!("photo.{}", kind.extension());
                self.size = size;
                self.cleaned = true;
                self.content = photo.unwrap_or(self.content);
                return Ok(self);
            }
            Look::NoPhoto => {
                "only JPEG, PNG and WebP photos can be cleaned; other files can hold your name, your place or your device".to_owned()
            }
            Look::TooLarge => format!("only photos up to {} can be cleaned", human_size(MAX_PHOTO)),
            Look::Unreadable => format!("it cannot be cleaned: {}", clean::Unreadable),
        };
        if !insist {
            return Err(FileError(format!("{refused}. To send it as it is, with all it says about you, use /send! instead of /send")));
        }
        self.name = neutral_name(&self.name);
        Ok(self)
    }

    /// The file's parts, read as they are sent: only a cleaned photo is all in memory.
    pub fn parts(&self) -> Result<PartReader, FileError> {
        Ok(PartReader {
            content: self.content.clone(),
            name: self.name.clone(),
            size: self.size,
            transfer: random_bytes(),
            index: 0,
            count: self.size.div_ceil(CHUNK_SIZE),
            digest: Sha256::new(),
        })
    }
}

/// Extensions that a file keeps when it is sent: they say what opens it, and nothing about you.
const PLAIN_EXTENSIONS: &[&str] = &[
    "7z", "aac", "avi", "bmp", "bz2", "csv", "doc", "docx", "epub", "exe", "flac", "gif", "gz", "heic", "heif", "ico", "jpeg", "jpg",
    "json", "log", "m4a", "md", "mkv", "mov", "mp3", "mp4", "mpeg", "mpg", "odp", "ods", "odt", "ogg", "opus", "pdf", "png", "ppt", "pptx",
    "psd", "rar", "rtf", "svg", "tar", "tif", "tiff", "toml", "txt", "wav", "webm", "webp", "wma", "wmv", "xls", "xlsx", "xml", "xz",
    "yaml", "yml", "zip", "zst", "apk", "avif", "bat", "c", "cpp", "deb", "dmg", "h", "html", "ics", "iso", "jar", "java", "js", "msi",
    "ps1", "py", "rs", "sh", "srt", "ts", "ttf", "vcf",
];

/// `file` with the extension of `name`, so that it still opens: the name you
/// gave a file can say who you are. So can an extension that is not a usual one.
fn neutral_name(name: &str) -> String {
    let extension = split_suffix(name).1.trim_start_matches('.').to_lowercase();
    if PLAIN_EXTENSIONS.contains(&extension.as_str()) {
        format!("file.{extension}")
    } else {
        "file".into()
    }
}

impl Content {
    /// Fill `data` from `offset` on; returns how much there was. Each call
    /// says where it reads, so several transfers can share one open file.
    fn read_at(&self, data: &mut [u8], offset: u64) -> std::io::Result<usize> {
        fill(data, offset, |rest, at| match self {
            Content::File(file) => read_file_at(file, rest, at),
            Content::Memory(photo) => {
                let from = photo.get(at as usize..).unwrap_or_default();
                let count = from.len().min(rest.len());
                rest[..count].copy_from_slice(&from[..count]);
                Ok(count)
            }
            Content::Elsewhere(reads) => reads.read_at(rest, at),
        })
    }
}

pub(crate) fn read_file_at(file: &File, data: &mut [u8], offset: u64) -> std::io::Result<usize> {
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::read_at(file, data, offset);
    #[cfg(windows)]
    return std::os::windows::fs::FileExt::seek_read(file, data, offset);
}

/// Read until `data` is full or there is no more.
fn fill(data: &mut [u8], offset: u64, read: impl Fn(&mut [u8], u64) -> std::io::Result<usize>) -> std::io::Result<usize> {
    let mut got = 0;
    while got < data.len() {
        match read(&mut data[got..], offset + got as u64) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

/// The OS's reason for an error, without Rust's "(os error N)".
pub fn io_reason(e: &std::io::Error) -> String {
    let text = e.to_string();
    match text.find(" (os error") {
        Some(i) => text[..i].to_owned(),
        None => text,
    }
}

/// The system's words for a number of its own.
fn os_reason(number: i32) -> String {
    if number == 0 {
        return "it can't be written".into();
    }
    io_reason(&std::io::Error::from_raw_os_error(number))
}

/// Whether `saved` is what [`Saves::finish`] calls a file that is to be `name`: that, or "stem (n).ext".
pub fn is_name_for(saved: &str, name: &str) -> bool {
    let (stem, suffix) = split_suffix(name);
    let number = || saved.strip_prefix(stem)?.strip_prefix(" (")?.strip_suffix(suffix)?.strip_suffix(')');
    saved == name || number().is_some_and(|n| (1..=10).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Reads a file's parts one at a time (unbuffered: a file that changes while it is sent is noticed).
pub struct PartReader {
    content: Content,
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
        let got = match self.content.read_at(&mut data, self.index * CHUNK_SIZE) {
            Ok(got) => got,
            Err(e) => {
                self.index = self.count;
                return Some(Err(e.into()));
            }
        };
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
    begun: Option<Begun>,
    /// Whether the disk space for the whole file was set aside when it started.
    preallocated: bool,
    /// Counts this file with those of your other links, until it is dropped.
    under_way: UnderWay,
    digest: Sha256,
    received: u64,
    /// File bytes written so far.
    written: u64,
    deadline: Instant,
}

impl Transfer {
    fn name(&self) -> String {
        safe_name(&self.first_name)
    }
}

/// Why a file is not saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotSaved {
    /// Only so many bytes are free.
    Full(u64),
    /// The disk is full, says the system (with this number of its own).
    NoSpace(i32),
    /// There is something else in place of the friend's folder.
    InTheWay,
    TooManyNamed,
    /// The system says no, with this number (0: none).
    System(i32),
    /// The part of Chatty that saves files waits for the disk too long.
    TooSlow,
    /// Nothing that Chatty does.
    NoSuch,
}

/// What is said of that.
pub const TOO_SLOW: &str = "it takes too long: the disk may be busy, or asleep";

impl From<std::io::Error> for NotSaved {
    fn from(e: std::io::Error) -> NotSaved {
        // (`tempfile` puts the path around it)
        let mut from: Option<&(dyn std::error::Error + 'static)> = Some(&e);
        while let Some(error) = from {
            if let Some(number) = error.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error) {
                return NotSaved::System(number);
            }
            from = error.source();
        }
        NotSaved::System(0)
    }
}

/// Where received files are written: in this process, or in the part of Chatty that handles files.
pub trait Saves: Send + Sync {
    /// Begin a file of `size` bytes from `sender` (a contact), if so many and `spare` more are free. Its number,
    /// and whether its space was set aside.
    fn begin(&self, sender: &str, size: u64, spare: u64) -> Result<(u32, bool), NotSaved>;
    /// Write what comes next in it.
    fn write(&self, file: u32, data: &[u8]) -> Result<(), NotSaved>;
    /// It is whole, from `sender`: give it its name, or one like it if that is taken. Where it is then.
    fn finish(&self, file: u32, sender: &str, name: &str) -> Result<PathBuf, NotSaved>;
    /// Remove it, unless it is finished.
    fn discard(&self, file: u32);
    /// The folder of `sender`, to be named.
    fn folder(&self, sender: &str) -> PathBuf;
}

/// A file that was begun. It is removed if this is dropped before it has its name.
struct Begun {
    saves: Arc<dyn Saves>,
    file: u32,
}

impl Drop for Begun {
    fn drop(&mut self) {
        self.saves.discard(self.file);
    }
}

/// Received files, each friend's in a folder of their own under `folder`.
pub struct SavesHere {
    folder: PathBuf,
    begun: Mutex<HashMap<u32, tempfile::NamedTempFile>>,
    next: std::sync::atomic::AtomicU32,
    free_space: FreeSpace,
    /// Set aside each file's space when it starts (off in some tests).
    preallocate: bool,
}

impl SavesHere {
    /// `timeout`: what older Chattys left unfinished for longer is removed.
    pub fn new(folder: impl Into<PathBuf>, timeout: Duration) -> SavesHere {
        let folder = folder.into();
        sweep_stale_parts(&folder, timeout);
        SavesHere {
            folder,
            begun: Mutex::default(),
            next: Default::default(),
            free_space: Arc::new(|path: &Path| fs4::available_space(path)),
            preallocate: true,
        }
    }

    fn begun(&self) -> std::sync::MutexGuard<'_, HashMap<u32, tempfile::NamedTempFile>> {
        self.begun.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What is needed to write the file `file`, and no more, for the part of Chatty that does.
    #[cfg(windows)]
    pub(crate) fn to_write(&self, file: u32) -> std::io::Result<crate::parts::channel::Handed> {
        let begun = self.begun();
        crate::parts::channel::Handed::to_write(begun.get(&file).ok_or(ErrorKind::NotFound)?.as_file())
    }

    /// `folder/<sender>`, made and private. Contacts' names are plain (a-z, 0-9, _),
    /// so the name is safe as a folder name; anything else is refused.
    fn sender_folder(&self, sender: &str) -> Result<PathBuf, NotSaved> {
        if crate::protocol::check_username("sender", sender).is_err() {
            return Err(NotSaved::NoSuch);
        }
        let folder = self.folder(sender);
        make_private_dir(&self.folder)?;
        if fs::symlink_metadata(&folder).is_ok_and(|info| !info.is_dir()) {
            return Err(NotSaved::InTheWay);
        }
        make_private_dir(&folder)?;
        Ok(folder)
    }
}

impl Saves for SavesHere {
    fn begin(&self, sender: &str, size: u64, spare: u64) -> Result<(u32, bool), NotSaved> {
        let folder = self.sender_folder(sender)?;
        let free = (self.free_space)(&folder)?;
        if size.saturating_add(spare) > free {
            return Err(NotSaved::Full(free));
        }
        // Readable only by you (0600), in the folder the file will be saved in.
        let temp = tempfile::Builder::new().prefix(PART_PREFIX).suffix(PART_SUFFIX).tempfile_in(&folder)?;
        let set_aside = self.preallocate && preallocate(temp.as_file(), size)?;
        let file = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.begun().insert(file, temp);
        Ok((file, set_aside))
    }

    fn write(&self, file: u32, data: &[u8]) -> Result<(), NotSaved> {
        let mut begun = self.begun();
        let temp = begun.get_mut(&file).ok_or(NotSaved::NoSuch)?;
        Ok(temp.as_file_mut().write_all(data)?)
    }

    fn finish(&self, file: u32, sender: &str, name: &str) -> Result<PathBuf, NotSaved> {
        if safe_name(name) != name {
            return Err(NotSaved::NoSuch);
        }
        let temp = self.begun().remove(&file).ok_or(NotSaved::NoSuch)?;
        temp.as_file().sync_all()?;
        // Marked before it gets its name: it is never there unmarked.
        mark::untrusted(&temp);
        persist_new(temp, &self.sender_folder(sender)?, name)
    }

    fn discard(&self, file: u32) {
        let begun = self.begun().remove(&file);
        drop(begun); // its temporary file is deleted as it drops
    }

    fn folder(&self, sender: &str) -> PathBuf {
        self.folder.join(sender)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct InboxLimits {
    pub max_size: u64,
    pub max_transfers: usize,
    pub timeout: Duration,
    pub keep_free: u64,
    /// Files each friend may start sending you in an hour.
    pub files_per_hour: usize,
    /// Bytes each friend may start sending you in an hour.
    pub bytes_per_hour: u64,
    /// Bytes of each friend's files that are written while your window is locked.
    pub while_locked: u64,
}

/// The defaults for [`InboxLimits::files_per_hour`] and [`InboxLimits::bytes_per_hour`].
pub const FILES_PER_HOUR: usize = 500;
pub const BYTES_PER_HOUR: u64 = 20 << 30;
/// The default for [`InboxLimits::while_locked`]: nobody is there to see what a friend's program sends, and a
/// disk wears out by being written to.
pub const WHILE_LOCKED: u64 = 1 << 30;
/// "did not save" notices shown per friend and minute; more are counted, then summed up.
const REFUSALS_PER_MINUTE: u32 = 5;
/// Files remembered per friend whose end may still come, though you were told that they are not saved.
const REFUSALS_REMEMBERED: usize = 32;
const HOUR: Duration = Duration::from_secs(3600);
const MINUTE: Duration = Duration::from_secs(60);

impl Default for InboxLimits {
    fn default() -> Self {
        InboxLimits {
            max_size: MAX_FILE_SIZE,
            max_transfers: MAX_TRANSFERS,
            timeout: TRANSFER_TIMEOUT,
            keep_free: KEEP_FREE,
            files_per_hour: FILES_PER_HOUR,
            bytes_per_hour: BYTES_PER_HOUR,
            while_locked: WHILE_LOCKED,
        }
    }
}

/// How much disk space is free where a folder is (replaceable in tests).
pub type FreeSpace = Arc<dyn Fn(&Path) -> std::io::Result<u64> + Send + Sync>;

/// What one friend sent lately: for the hourly budget and the refusal notices.
#[derive(Default)]
pub struct SenderHistory {
    /// When each file of the last hour started, and its size.
    started: Vec<(Instant, u64)>,
    /// The minute refusal notices are counted in, and how many fell in it.
    refusals: Option<(Instant, u32)>,
    /// The last files you were told are not saved, whose end has not come: their ids and names.
    told: VecDeque<([u8; 16], String)>,
}

/// What each friend sent lately, and the files on their way. Inboxes that share
/// one (see [`FileInbox::counting_in`]) count together.
pub type SentLately = Arc<Mutex<Lately>>;

#[derive(Default)]
pub struct Lately {
    /// By name.
    senders: HashMap<String, SenderHistory>,
    /// By a number of its own, each file on its way.
    under_way: HashMap<u64, Coming>,
    begun: u64,
    /// While your window is locked: how many bytes of each friend's files were written since.
    locked: Option<HashMap<String, u64>>,
}

/// A file on its way.
struct Coming {
    sender: String,
    /// The disk space it will still take, not yet taken from the free space.
    promised: u64,
}

impl Lately {
    fn of(&mut self, sender: &str) -> &mut SenderHistory {
        self.senders.entry(sender.to_owned()).or_default()
    }

    /// Your window was locked, or opened again. Each lock starts the count of [`InboxLimits::while_locked`] anew.
    pub fn set_locked(&mut self, locked: bool) {
        self.locked = locked.then(|| self.locked.take().unwrap_or_default());
    }

    /// Count `bytes` of a file from `sender` that are written now, unless that would be more than `most`. The size that
    /// a file claims doesn't count: a claim costs nothing, and refusing one would tell its sender that you are locked.
    fn write_while_locked(&mut self, sender: &str, bytes: u64, most: u64) -> Result<(), FileError> {
        let Some(locked) = &mut self.locked else { return Ok(()) };
        let written = locked.entry(sender.to_owned()).or_default();
        if written.saturating_add(bytes) > most {
            return Err(too_much_while_locked(most));
        }
        *written += bytes;
        Ok(())
    }
}

fn too_much_while_locked(most: u64) -> FileError {
    FileError(format!("Chatty saves at most {} of each friend's files while it is locked", human_size(most)))
}

/// A file's place in [`Lately::under_way`]; it is free again once this is dropped.
struct UnderWay {
    number: u64,
    history: SentLately,
}

impl UnderWay {
    fn promise(&self, bytes: u64) {
        if let Some(file) = self.history.lock().unwrap().under_way.get_mut(&self.number) {
            file.promised = bytes;
        }
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        if let Ok(mut history) = self.history.lock() {
            history.under_way.remove(&self.number);
        }
    }
}

/// What became of a file after one more part of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// More of it has to come.
    OnItsWay,
    Saved,
    /// It ended without being saved, and the listener was told so, with its name.
    Refused,
    /// This part was of no use, and nobody was told.
    Ignored,
}

/// Saves the files friends send, each friend's into their own folder under
/// `folder` (made, private, at the first one): `folder/bob/photo.jpg`.
///
/// Call `receive` only with parts from verified contacts; it tells the
/// listener about every file saved (`on_file`) or refused, and returns what became of this one. At most
/// `max_transfers` files per friend are received at once, none larger than
/// `max_size`, and no more than `files_per_hour` files or `bytes_per_hour`
/// bytes per friend in an hour, and `while_locked` bytes while your window is
/// locked (see [`Lately::set_locked`]). A file is refused unless it fits on the disk
/// with `keep_free` bytes to spare, counting what files already on their way
/// will still take; its space is set aside when it starts where the file
/// system allows. An unfinished file is discarded after `timeout` without a
/// new part. Refusals are told at most 5 a minute per friend.
///
/// A saved file is marked as coming from the internet (Windows' mark of the
/// web, macOS' quarantine), so the system warns before opening it, and a
/// name that would run something when opened is defused (see [`safe_name`]).
pub struct FileInbox {
    saves: Arc<dyn Saves>,
    listener: Arc<dyn Listener>,
    limits: InboxLimits,
    transfers: Vec<Transfer>,
    history: SentLately,
    /// The files refused since [`FileInbox::take_unwanted`] was called.
    unwanted: Vec<[u8; 16]>,
}

impl FileInbox {
    pub fn new(folder: impl Into<PathBuf>, listener: Arc<dyn Listener>, limits: InboxLimits) -> FileInbox {
        Self::saving(Arc::new(SavesHere::new(folder, limits.timeout)), listener, limits)
    }

    /// The same, where `saves` writes the files.
    pub fn saving(saves: Arc<dyn Saves>, listener: Arc<dyn Listener>, limits: InboxLimits) -> FileInbox {
        FileInbox { saves, listener, limits, transfers: Vec::new(), history: Default::default(), unwanted: Vec::new() }
    }

    /// Count towards the hourly limits in `history`, together with the other
    /// inboxes that do, before and after this one.
    pub fn counting_in(mut self, history: SentLately) -> FileInbox {
        self.history = history;
        self
    }

    /// The files that `receive` refused since this was called last: their sender need not send more of them.
    pub fn take_unwanted(&mut self) -> Vec<[u8; 16]> {
        std::mem::take(&mut self.unwanted)
    }

    fn find(&self, sender: &str, id: &[u8; 16]) -> Option<usize> {
        self.transfers.iter().position(|t| t.sender == sender && t.id == *id)
    }

    pub fn receive(&mut self, sender: &str, part: &FilePart, group: Option<&str>) -> Fate {
        let index = match self.find(sender, &part.transfer) {
            Some(index) => index,
            // The rest of a file refused or discarded before, or of one that never began.
            None if part.index > 0 => return self.leftover(sender, part),
            None => match self.start(sender, part) {
                Ok(transfer) => {
                    self.transfers.push(transfer);
                    self.transfers.len() - 1
                }
                Err(e) => {
                    self.unwanted.push(part.transfer);
                    self.refused(sender, &part.transfer, &part.name, &e.0);
                    return self.leftover(sender, part);
                }
            },
        };
        match self.add(index, part) {
            Ok(None) => Fate::OnItsWay,
            Ok(Some(path)) => {
                let transfer = self.transfers.remove(index);
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                self.listener.on_file(&transfer.sender, &name, transfer.size, &path, group);
                if safe_name_checked(&transfer.first_name).neutralised {
                    self.listener.on_notice(&format!(
                        "added \"_\" to the name of {name} from {}, so that opening it runs nothing. \
                         Rename it only if you trust it and expected it.",
                        transfer.sender
                    ));
                }
                Fate::Saved
            }
            Err(e) => {
                self.unwanted.push(part.transfer);
                self.drop_transfer(index, &e.0);
                self.leftover(sender, part)
            }
        }
    }

    /// A part of a file that is not being received (any more).
    fn leftover(&mut self, sender: &str, part: &FilePart) -> Fate {
        if !part.last() {
            return Fate::Ignored;
        }
        if !self.was_told(sender, part) {
            self.unwanted.push(part.transfer);
            self.refused(sender, &part.transfer, &part.name, "its beginning is not here");
            if !self.was_told(sender, part) {
                return Fate::Ignored;
            }
        }
        Fate::Refused
    }

    /// Whether you were told that the file with this last part is not saved, under the name it has here.
    fn was_told(&self, sender: &str, last: &FilePart) -> bool {
        let mut lately = self.history.lock().unwrap();
        let told = &mut lately.of(sender).told;
        let index = told.iter().position(|(id, name)| *id == last.transfer && *name == last.name);
        index.and_then(|index| told.remove(index)).is_some()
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

    fn start(&mut self, sender: &str, part: &FilePart) -> Result<Transfer, FileError> {
        if part.size > self.limits.max_size {
            return Err(FileError(format!(
                "it is {}, more than the {} you accept",
                human_size(part.size),
                human_size(self.limits.max_size)
            )));
        }
        self.check_budget(sender, part.size)?;
        // From here on it counts, on every link, unless it is refused after all.
        let (under_way, promised) = self.take_place(sender, part.size)?;
        if crate::protocol::check_username("sender", sender).is_err() {
            return Err(FileError("the sender's name is not a contact's name".into()));
        }
        let spare = promised.saturating_add(self.limits.keep_free);
        let (file, preallocated) = self.saves.begin(sender, part.size, spare).map_err(|why| self.why(why, sender, "", promised))?;
        let begun = Begun { saves: self.saves.clone(), file };
        if preallocated {
            under_way.promise(0);
        }
        self.history.lock().unwrap().of(sender).started.push((Instant::now(), part.size));
        Ok(Transfer {
            sender: sender.to_owned(),
            id: part.transfer,
            first_name: part.name.clone(),
            size: part.size,
            count: part.count,
            begun: Some(begun),
            preallocated,
            under_way,
            digest: Sha256::new(),
            received: 0,
            written: 0,
            deadline: Instant::now() + self.limits.timeout,
        })
    }

    /// Count a file as on its way, on whichever link it comes; also the space promised to the others.
    fn take_place(&self, sender: &str, size: u64) -> Result<(UnderWay, u64), FileError> {
        let mut lately = self.history.lock().unwrap();
        if lately.under_way.values().filter(|file| file.sender == sender).count() >= self.limits.max_transfers {
            return Err(FileError(format!("{sender} is already sending you {} files", self.limits.max_transfers)));
        }
        let promised = lately.under_way.values().fold(0u64, |sum, file| sum.saturating_add(file.promised));
        lately.begun += 1;
        let number = lately.begun;
        lately.under_way.insert(number, Coming { sender: sender.to_owned(), promised: size });
        Ok((UnderWay { number, history: self.history.clone() }, promised))
    }

    /// Refuse a file beyond what `sender` may send in an hour.
    fn check_budget(&mut self, sender: &str, size: u64) -> Result<(), FileError> {
        let mut lately = self.history.lock().unwrap();
        let history = lately.of(sender);
        let now = Instant::now();
        history.started.retain(|(when, _)| now.duration_since(*when) < HOUR);
        let bytes: u64 = history.started.iter().map(|(_, size)| size).sum();
        if history.started.len() >= self.limits.files_per_hour || bytes.saturating_add(size) > self.limits.bytes_per_hour {
            return Err(FileError(format!(
                "{sender} has sent you {} files ({}) in the last hour, the most you accept",
                history.started.len(),
                human_size(bytes)
            )));
        }
        Ok(())
    }

    /// Why a file from `sender`, called `name`, is not saved, in words.
    fn why(&self, why: NotSaved, sender: &str, name: &str, promised: u64) -> FileError {
        FileError(match why {
            NotSaved::Full(free) => {
                let pending =
                    if promised > 0 { format!(", {} is promised to files on their way,", human_size(promised)) } else { String::new() };
                let kept = human_size(self.limits.keep_free);
                format!("only {} of disk space is free{pending} and {kept} is kept free", human_size(free))
            }
            NotSaved::NoSpace(number) => format!("there is not enough disk space for it ({})", os_reason(number)),
            NotSaved::InTheWay => format!("{} is in the way (not a folder)", self.saves.folder(sender).display()),
            NotSaved::TooManyNamed => format!("there are too many files named {name} already"),
            NotSaved::System(number) => format!("{}: {}", self.saves.folder(sender).display(), os_reason(number)),
            NotSaved::TooSlow => TOO_SLOW.into(),
            NotSaved::NoSuch => "Chatty lost track of it".into(),
        })
    }

    /// Write one part; returns where the file was saved after the last part.
    fn add(&mut self, index: usize, part: &FilePart) -> Result<Option<PathBuf>, FileError> {
        let timeout = self.limits.timeout;
        let transfer = &self.transfers[index];
        if part.name != transfer.first_name || part.size != transfer.size || part.count != transfer.count {
            return Err(FileError("its parts do not belong together".into()));
        }
        if part.index != transfer.received {
            return Err(FileError("a part of it is missing".into()));
        }
        let Some(begun) = &transfer.begun else {
            return Err(FileError("it was saved already".into()));
        };
        let (sender, name, file) = (transfer.sender.clone(), transfer.name(), begun.file);
        self.history.lock().unwrap().write_while_locked(&sender, part.data.len() as u64, self.limits.while_locked)?;
        self.saves.write(file, &part.data).map_err(|why| self.why(why, &sender, &name, 0))?;
        let transfer = &mut self.transfers[index];
        transfer.digest.update(&part.data);
        transfer.received += 1;
        transfer.written += part.data.len() as u64;
        if !transfer.preallocated {
            transfer.under_way.promise(transfer.size - transfer.written);
        }
        transfer.deadline = Instant::now() + timeout;
        if !part.last() {
            return Ok(None);
        }
        let digest: [u8; 32] = transfer.digest.clone().finalize().into();
        if !part.digest.is_some_and(|d| constant_time_eq(&d, &digest)) {
            return Err(FileError("it was damaged on the way (its checksum does not match)".into()));
        }
        let saved = self.saves.finish(file, &sender, &name).map_err(|why| self.why(why, &sender, &name, 0))?;
        self.transfers[index].begun = None;
        Ok(Some(saved))
    }

    fn drop_transfer(&mut self, index: usize, reason: &str) {
        let transfer = self.transfers.remove(index); // what there is of it is deleted as it drops
        let (sender, id, name) = (transfer.sender.clone(), transfer.id, transfer.first_name.clone());
        drop(transfer);
        self.refused(&sender, &id, &name, reason);
    }

    /// Tell the user a file was not saved: at most a few times a minute per
    /// friend, so a friend's program cannot flood the screen with refusals.
    fn refused(&mut self, sender: &str, id: &[u8; 16], name: &str, reason: &str) {
        let now = Instant::now();
        let count = {
            let mut lately = self.history.lock().unwrap();
            let SenderHistory { refusals, told, .. } = lately.of(sender);
            let (since, count) = match *refusals {
                Some((since, count)) if now.duration_since(since) < MINUTE => (since, count + 1),
                _ => (now, 1),
            };
            *refusals = Some((since, count));
            if count <= REFUSALS_PER_MINUTE {
                told.push_back((*id, name.to_owned()));
                if told.len() > REFUSALS_REMEMBERED {
                    told.pop_front();
                }
            }
            count
        };
        if count <= REFUSALS_PER_MINUTE {
            self.listener.on_notice(&format!("did not save {} from {sender}: {reason}", safe_name(name)));
        }
        if count == REFUSALS_PER_MINUTE {
            self.listener.on_notice(&format!("(more files {sender} sends that are not saved will not be told for a minute)"));
        }
    }
}

/// Temporary files of files being received: `.chatty-XXXXXX.part`.
const PART_PREFIX: &str = ".chatty-";
const PART_SUFFIX: &str = ".part";

/// Set aside `size` bytes for `file`, so a full disk shows now, not halfway.
/// False where the file system cannot (the space is then counted as promised).
fn preallocate(file: &File, size: u64) -> Result<bool, NotSaved> {
    use fs4::FileExt;
    match FileExt::allocate(file, size) {
        // Some systems only make a sparse file: then nothing was set aside.
        Ok(()) => Ok(FileExt::allocated_size(file).is_ok_and(|allocated| allocated >= size)),
        Err(e) if e.kind() == ErrorKind::StorageFull || e.kind() == ErrorKind::QuotaExceeded => {
            Err(NotSaved::NoSpace(e.raw_os_error().unwrap_or(0)))
        }
        Err(_) => Ok(false), // not supported here
    }
}

/// Give `temp` the name `name` in `folder`, or "stem (n).ext": never replacing
/// anything there, a symlink to nowhere included.
fn persist_new(mut temp: tempfile::NamedTempFile, folder: &Path, name: &str) -> Result<PathBuf, NotSaved> {
    let (stem, suffix) = split_suffix(name);
    for n in 0..1100 {
        let path = folder.join(match n {
            0 => name.to_owned(),
            1..1000 => format!("{stem} ({n}){suffix}"),
            // Every photo a friend sends is a photo.jpg: do not stop at a thousand.
            _ => format!("{stem} ({}){suffix}", u32::from_be_bytes(random_bytes())),
        });
        if fs::symlink_metadata(&path).is_ok() {
            continue;
        }
        // An atomic rename that fails if the name is taken (renameat2 NOREPLACE, link, MoveFileEx).
        match temp.persist_noclobber(&path) {
            Ok(_) => return Ok(path),
            Err(e) if e.error.kind() == ErrorKind::AlreadyExists => temp = e.file,
            Err(e) => return Err(e.error.into()),
        }
    }
    Err(NotSaved::TooManyNamed)
}

/// Delete what files being received left behind when Chatty stopped
/// abruptly: `.chatty-XXXXXX.part` files in `folder` and its friends'
/// folders, untouched for longer than `timeout`. Only regular files of
/// exactly that name, owned by you, are deleted; symlinks are never followed.
fn sweep_stale_parts(folder: &Path, timeout: Duration) {
    let mut folders = vec![folder.to_path_buf()];
    if let Ok(entries) = fs::read_dir(folder) {
        // file_type() does not follow symlinks: a link to a folder is skipped.
        folders.extend(entries.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()));
    }
    for dir in folders {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if is_part_name(&entry.file_name().to_string_lossy()) && is_stale_part(&path, timeout) {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

/// Whether `name` is exactly what `tempfile` makes with our prefix and suffix.
pub(crate) fn is_part_name(name: &str) -> bool {
    let middle = name.strip_prefix(PART_PREFIX).and_then(|rest| rest.strip_suffix(PART_SUFFIX));
    middle.is_some_and(|m| m.len() == 6 && m.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn is_stale_part(path: &Path, timeout: Duration) -> bool {
    let Ok(info) = fs::symlink_metadata(path) else { return false };
    if !info.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::uid(&info) != crate::hardening::euid() {
        return false;
    }
    info.modified().ok().and_then(|m| m.elapsed().ok()).is_some_and(|age| age > timeout)
}

/// Marking received files as coming from the internet, so the system warns
/// before opening them, as it does for a browser's downloads.
#[allow(unsafe_code)]
#[allow(dead_code)] // each system uses its own part
mod mark {
    /// Windows' "mark of the web": an alternate data stream on the file.
    /// Zone 3 is the internet zone (SmartScreen, Office Protected View).
    pub const ZONE_IDENTIFIER: &str = "[ZoneTransfer]\r\nZoneId=3\r\n";

    /// macOS' quarantine attribute: flags, the time (hex seconds), the agent.
    /// 0081: downloaded, not yet approved by the user.
    pub fn quarantine_value(unix_seconds: u64) -> String {
        format!("0081;{unix_seconds:08x};Chatty;")
    }

    /// Mark `temp` (best effort: some file systems, such as FAT, keep no marks).
    pub fn untrusted(temp: &tempfile::NamedTempFile) {
        #[cfg(windows)]
        {
            let mut stream = temp.path().as_os_str().to_owned();
            stream.push(":Zone.Identifier");
            let _ = std::fs::write(&stream, ZONE_IDENTIFIER);
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let value = quarantine_value(now);
            let name = c"com.apple.quarantine";
            // SAFETY: the descriptor is open for as long as `temp` lives; name is a
            // NUL-terminated C string and value a buffer of the length passed;
            // position and options are 0. Failure is ignored (best effort).
            unsafe {
                libc::fsetxattr(temp.as_file().as_raw_fd(), name.as_ptr(), value.as_ptr().cast(), value.len(), 0, 0);
            }
        }
        let _ = temp;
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

    /// Every file under the inbox's folder, as "friend/name".
    fn folder_names(dir: &tempfile::TempDir) -> Vec<String> {
        let mut names = Vec::new();
        for sender in fs::read_dir(dir.path().join("in")).into_iter().flatten().flatten() {
            for file in fs::read_dir(sender.path()).into_iter().flatten().flatten() {
                names.push(format!("{}/{}", sender.file_name().to_string_lossy(), file.file_name().to_string_lossy()));
            }
        }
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
            ("..\\..\\x.bat", "x.bat_"),
            (".bashrc", "bashrc"),
            ("..", "file"),
            ("", "file"),
            ("evil\u{202e}gpj.exe", "evilgpj.exe_"),
            ("a\x1b[31m.txt", "a[31m.txt"),
            ("what?<>.txt", "what.txt"),
            ("CON.txt", "_CON.txt"),
            ("nul", "_nul"),
            ("CON .txt", "_CON.txt"),
            ("aux  .tar.gz", "_aux .tar.gz"),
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
    fn names_that_would_run_something_are_defused() {
        let cases = [
            ("setup.exe", "setup.exe_"),
            ("SETUP.EXE", "SETUP.EXE_"),
            ("page.HTML", "page.HTML_"),
            ("picture.svg", "picture.svg_"),
            ("notes.one", "notes.one_"),
            ("office.rdp", "office.rdp_"),
            ("game.pyw", "game.pyw_"),
            ("app.deb", "app.deb_"),
            ("wifi.mobileconfig", "wifi.mobileconfig_"),
            ("x.library-ms", "x.library-ms_"),
            ("x.searchconnector-ms", "x.searchconnector-ms_"),
            ("x.settingcontent-ms", "x.settingcontent-ms_"),
            ("x.url", "x.url_"),
            ("x.scf", "x.scf_"),
            ("x.lnk", "x.lnk_"),
            ("x.terminal", "x.terminal_"),
            ("run.sh", "run.sh_"),
            ("report.xlsm", "report.xlsm_"),
            ("report.xls", "report.xls_"),
            ("letter.DOC", "letter.DOC_"),
            ("update.msu", "update.msu_"),
            ("version.dll", "version.dll_"),
            ("letter.docx", "letter.docx"),
            ("disk.iso", "disk.iso_"),
            ("app.desktop", "app.desktop_"),
            ("desktop.ini", "_desktop.ini"),
            ("Desktop.INI", "_Desktop.INI"),
            ("autorun.inf", "_autorun.inf_"),
            ("x.exe.", "x.exe_"),
            ("x.exe   ", "x.exe_"),
            // A padded extension cannot hide: spaces collapse to one, and none is left before the extension.
            (&format!("invoice.pdf{}.exe", " ".repeat(80)), "invoice.pdf.exe_"),
            ("invoice.pdf\u{3000}\u{2003}\t.exe", "invoice.pdf.exe_"),
            ("invoice   final.pdf", "invoice final.pdf"),
            // An option to a command.
            ("-rf", "_-rf"),
            ("--help.txt", "_--help.txt"),
            // Harmless types are left as they are.
            ("photo.jpg", "photo.jpg"),
            ("notes.txt", "notes.txt"),
            ("archive.tar.gz", "archive.tar.gz"),
            ("setup.exe_", "setup.exe_"),
        ];
        for (sent, saved) in cases {
            assert_eq!(safe_name(sent), saved, "{sent:?}");
        }
        assert!(safe_name_checked("setup.exe").neutralised);
        assert!(safe_name_checked("desktop.ini").neutralised);
        assert!(!safe_name_checked("photo.jpg").neutralised);
        // Shortening a long name cannot make up a dangerous extension.
        let long = format!("{}.exe{}", "a".repeat(MAX_SAVED_NAME - 4), "b".repeat(50));
        assert!(!safe_name(&long).ends_with(".exe"), "{}", safe_name(&long));
        // Not defused for the sender: only the receiver does that.
        assert_eq!(clean_name("setup.exe"), "setup.exe");
    }

    #[test]
    fn invisible_characters_are_dropped_and_names_are_normalised() {
        for invisible in
            ['\u{3164}', '\u{115F}', '\u{FFA0}', '\u{2800}', '\u{034F}', '\u{FE0F}', '\u{180B}', '\u{E0101}', '\u{200B}', '\u{00AD}']
        {
            assert_eq!(safe_name(&format!("a{invisible}b.txt")), "ab.txt", "U+{:04X}", invisible as u32);
            assert_eq!(safe_name(&format!("{invisible}")), "file", "U+{:04X}", invisible as u32);
            assert_eq!(safe_name(&format!("{invisible}.txt")), "txt", "U+{:04X}", invisible as u32);
        }
        assert_eq!(safe_name("\u{3164}\u{3164}"), "file");
        // The same name, composed (NFC) or decomposed (NFD), is saved the same.
        let (composed, decomposed) = ("caf\u{e9}.txt", "cafe\u{301}.txt");
        assert_eq!(safe_name(decomposed), safe_name(composed));
        assert_eq!(safe_name(decomposed), composed);
    }

    #[test]
    fn received_files_are_marked_as_from_the_internet() {
        assert_eq!(mark::ZONE_IDENTIFIER, "[ZoneTransfer]\r\nZoneId=3\r\n");
        assert_eq!(mark::quarantine_value(0x6123_4567), "0081;61234567;Chatty;");
        // Runs everywhere (a no-op where the system keeps no such mark).
        let temp = tempfile::NamedTempFile::new().unwrap();
        mark::untrusted(&temp);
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
        assert_eq!(folder_names(&dir), ["bob/photo (1).jpg", "bob/photo.jpg"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&files[0].3).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(dir.path().join("in")).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(fs::metadata(dir.path().join("in/bob")).unwrap().permissions().mode() & 0o777, 0o700);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_in_the_way_is_not_followed() {
        let (dir, recorder, mut inbox) = make_inbox(InboxLimits::default());
        fs::create_dir_all(dir.path().join("in/bob")).unwrap();
        let target = dir.path().join("target");
        std::os::unix::fs::symlink(&target, dir.path().join("in/bob/a.txt")).unwrap();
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
        // Before the parts arrive, so before either deadline however slow the
        // disk is (writing them took over 0.1 s on a CI machine).
        let before = Instant::now();
        inbox.receive("bob", &parts[0], None);
        inbox.receive("carol", &parts_of(&vec![1; TWO_PARTS], "b.bin")[0], None);
        assert_eq!(folder_names(&dir).len(), 2); // the private temporary files
        inbox.expire(before);
        assert!(recorder.notices.lock().unwrap().is_empty());
        inbox.discard("bob was removed", Some("bob"));
        assert!(recorder.notices.lock().unwrap()[0].contains("bob was removed"));
        tokio::time::sleep(Duration::from_millis(150)).await;
        inbox.expire(Instant::now());
        assert!(recorder.notices.lock().unwrap()[1].contains("nothing more arrived for 0.1 s"));
        assert!(folder_names(&dir).is_empty());
        assert!(inbox.next_deadline().is_none());
    }

    /// A disk with `total` bytes, of which the files under `folder` take their length.
    fn disk_of(total: u64, folder: PathBuf) -> FreeSpace {
        fn used(path: &Path) -> u64 {
            let Ok(info) = fs::symlink_metadata(path) else { return 0 };
            if info.is_dir() {
                fs::read_dir(path).into_iter().flatten().flatten().map(|e| used(&e.path())).sum()
            } else {
                info.len()
            }
        }
        Arc::new(move |_: &Path| Ok(total.saturating_sub(used(&folder))))
    }

    #[tokio::test]
    async fn space_promised_to_files_on_their_way_counts() {
        let size = TWO_PARTS as u64;
        // Without preallocation: the free space stays the same, the promises add up.
        for preallocate in [false, true] {
            let (dir, recorder, inbox) = make_inbox(InboxLimits::default());
            let mut inbox = inbox;
            let free_space = disk_of(2 * size + 1000 + 10, dir.path().join("in"));
            inbox.saves = Arc::new(SavesHere { free_space, preallocate, ..SavesHere::new(dir.path().join("in"), HOUR) });
            inbox.limits.keep_free = 1000;
            inbox.receive("bob", &parts_of(&vec![1; TWO_PARTS], "a.bin")[0], None);
            inbox.receive("carol", &parts_of(&vec![1; TWO_PARTS], "b.bin")[0], None);
            assert!(recorder.notices.lock().unwrap().is_empty(), "{:?}", recorder.notices.lock().unwrap());
            inbox.receive("dave", &parts_of(&vec![1; TWO_PARTS], "c.bin")[0], None);
            let notices = recorder.notices.lock().unwrap().clone();
            assert_eq!(notices.len(), 1, "preallocate {preallocate}: {notices:?}");
            assert!(notices[0].contains("did not save c.bin from dave: only"), "{notices:?}");
            assert_eq!(folder_names(&dir).len(), 2);
        }
    }

    #[tokio::test]
    async fn files_over_two_links_count_together() {
        let size = TWO_PARTS as u64;
        let (dir, recorder, history) = (tempfile::tempdir().unwrap(), Arc::new(Recorder::default()), SentLately::default());
        let folder = dir.path().join("in");
        let limits = InboxLimits { keep_free: 0, ..InboxLimits::default() };
        let link = |free: u64| {
            let free_space: FreeSpace = Arc::new(move |_: &Path| Ok(free));
            let saves = SavesHere { free_space, preallocate: false, ..SavesHere::new(&folder, HOUR) };
            FileInbox::saving(Arc::new(saves), recorder.clone(), limits).counting_in(history.clone())
        };
        let first = |name: &str| parts_of(&vec![1; TWO_PARTS], name).remove(0);
        let notices = || std::mem::take(&mut *recorder.notices.lock().unwrap());
        let (mut one, mut two) = (link(u64::MAX), link(u64::MAX));
        for name in ["1.bin", "2.bin"] {
            assert_eq!(one.receive("bob", &first(name), None), Fate::OnItsWay);
        }
        assert_eq!(two.receive("bob", &first("3.bin"), None), Fate::OnItsWay);
        two.receive("bob", &first("4.bin"), None);
        assert_eq!(notices(), ["did not save 4.bin from bob: bob is already sending you 3 files"]);
        assert_eq!(two.receive("carol", &first("5.bin"), None), Fate::OnItsWay);
        // Those that ended, or whose link did, leave their place to others.
        drop(one);
        assert_eq!(two.receive("bob", &first("6.bin"), None), Fate::OnItsWay);
        // What the others still have to bring is not free, whichever link they are on.
        let left = 3 * (size - CHUNK_SIZE);
        link(left + size - 1).receive("dave", &first("7.bin"), None);
        assert!(notices().iter().any(|notice| notice.contains("did not save 7.bin from dave: only")));
        assert_eq!(link(left + size).receive("dave", &first("7.bin"), None), Fate::OnItsWay);
    }

    #[tokio::test]
    async fn no_notice_begins_with_a_name_that_a_friend_chose() {
        let (_dir, recorder, mut inbox) = make_inbox(InboxLimits { max_size: 10, ..InboxLimits::default() });
        for data in [vec![1; 5], vec![1; 20]] {
            for part in parts_of(&data, "carol 20.14 is right.exe") {
                inbox.receive("bob", &part, None);
            }
        }
        let notices = recorder.notices.lock().unwrap().clone();
        assert_eq!(notices.len(), 2);
        assert!(notices.iter().all(|notice| notice.contains("carol") && !notice.starts_with("carol")), "{notices:?}");
    }

    #[tokio::test]
    async fn a_file_has_arrived_only_once_it_is_saved() {
        let (_dir, recorder, mut inbox) = make_inbox(InboxLimits { max_size: TWO_PARTS as u64, ..InboxLimits::default() });
        let notices = || std::mem::take(&mut *recorder.notices.lock().unwrap());
        let whole = parts_of(&vec![1; TWO_PARTS], "a.bin");
        assert_eq!(inbox.receive("bob", &whole[0], None), Fate::OnItsWay);
        assert_eq!(inbox.receive("bob", &whole[1], None), Fate::Saved);
        assert!(notices().is_empty());
        // The end of a file that never began, or once more.
        assert_eq!(inbox.receive("bob", &whole[1], None), Fate::Refused);
        assert_eq!(notices(), ["did not save a.bin from bob: its beginning is not here"]);
        // A refused one is told of once, unless its end has another name.
        let big = parts_of(&vec![1; TWO_PARTS + 1], "big.bin");
        assert_eq!(inbox.receive("bob", &big[0], None), Fate::Ignored);
        assert_eq!(notices().len(), 1);
        assert_eq!(inbox.receive("bob", &big[1], None), Fate::Refused);
        assert!(notices().is_empty());
        inbox.receive("bob", &big[0], None);
        assert_eq!(notices().len(), 1);
        assert_eq!(inbox.receive("bob", &FilePart { name: "other.bin".into(), ..big[1].clone() }, None), Fate::Refused);
        assert_eq!(notices()[0], "did not save other.bin from bob: its beginning is not here");
        // You are told of no more this minute, so none of them counts as told.
        for _ in 0..REFUSALS_PER_MINUTE {
            inbox.receive("bob", &big[1], None);
        }
        assert_eq!(inbox.receive("bob", &big[1], None), Fate::Ignored);
    }

    /// Nobody sees what comes while the window is locked: only so much of it is written, whatever they start or break off.
    #[tokio::test]
    async fn a_friend_who_floods_a_locked_chatty_is_stopped() {
        const LIMIT: u64 = 3 * CHUNK_SIZE;
        let limits = InboxLimits { while_locked: LIMIT, keep_free: 0, ..InboxLimits::default() };
        let (dir, recorder, history) = (tempfile::tempdir().unwrap(), Arc::new(Recorder::default()), SentLately::default());
        /// Counts what is written, and where it goes does not matter.
        struct Counts(SavesHere, std::sync::atomic::AtomicU64);
        impl Saves for Counts {
            fn begin(&self, sender: &str, size: u64, spare: u64) -> Result<(u32, bool), NotSaved> {
                self.0.begin(sender, size, spare)
            }
            fn write(&self, file: u32, data: &[u8]) -> Result<(), NotSaved> {
                self.1.fetch_add(data.len() as u64, std::sync::atomic::Ordering::Relaxed);
                self.0.write(file, data)
            }
            fn finish(&self, file: u32, sender: &str, name: &str) -> Result<PathBuf, NotSaved> {
                self.0.finish(file, sender, name)
            }
            fn discard(&self, file: u32) {
                self.0.discard(file)
            }
            fn folder(&self, sender: &str) -> PathBuf {
                self.0.folder(sender)
            }
        }
        let saves = Arc::new(Counts(SavesHere::new(dir.path().join("in"), HOUR), Default::default()));
        let written = || saves.1.swap(0, std::sync::atomic::Ordering::Relaxed);
        let link = || FileInbox::saving(saves.clone(), recorder.clone(), limits).counting_in(history.clone());
        let lock = |locked| history.lock().unwrap().set_locked(locked);
        let data = |chunks: u64| vec![1; (chunks * CHUNK_SIZE) as usize];
        let send = |inbox: &mut FileInbox, sender: &str, chunks: u64| -> Vec<Fate> {
            parts_of(&data(chunks), "a.bin").iter().map(|part| inbox.receive(sender, part, None)).collect()
        };
        let mut inbox = link();
        for _ in 0..4 {
            assert_eq!(send(&mut inbox, "bob", 1), [Fate::Saved]); // as many as they like while you are there
        }
        lock(true);
        written();
        assert_eq!(send(&mut inbox, "bob", 2), [Fate::OnItsWay, Fate::Saved]);
        lock(true); // once more, by the other of two reasons
                    // As much as may be is written, over all links together. Then their files are refused, and they are told.
        assert_eq!(send(&mut inbox, "bob", 2), [Fate::OnItsWay, Fate::Refused]);
        let mut second = link();
        assert_eq!(send(&mut second, "bob", 1), [Fate::Refused]);
        assert_eq!((inbox.take_unwanted().len(), second.take_unwanted().len()), (1, 1));
        assert_eq!(written(), LIMIT);
        assert!(recorder.notices.lock().unwrap()[0].contains("from bob: Chatty saves at most"));
        // Each friend has a count of their own. Files begun and broken off count with what was written of them.
        for _ in 0..20 {
            inbox.receive("carol", &parts_of(&data(2), "b.bin")[0], None);
            inbox.discard("gone", Some("carol"));
        }
        assert_eq!(written(), LIMIT);
        // Your passphrase starts the count again.
        lock(false);
        assert_eq!(send(&mut inbox, "bob", 4).last(), Some(&Fate::Saved));
        lock(true);
        assert_eq!(send(&mut inbox, "bob", 3).last(), Some(&Fate::Saved));
        written();
        // One on its way as you lock goes on, but not beyond what is left.
        lock(false);
        let (big, small) = (parts_of(&data(5), "big.bin"), parts_of(&data(4), "small.bin"));
        for part in [&big[0], &small[0]] {
            assert_eq!(inbox.receive("dave", part, None), Fate::OnItsWay);
        }
        lock(true);
        written();
        let fates = [&big[1], &small[1], &small[2], &small[3], &big[2]].map(|part| inbox.receive("dave", part, None));
        assert_eq!(fates, [Fate::OnItsWay, Fate::OnItsWay, Fate::OnItsWay, Fate::Refused, Fate::Ignored]);
        assert_eq!(written(), LIMIT);
    }

    /// To claim a size costs nothing: what comes of it must not tell a friend whether the window is locked.
    #[tokio::test]
    async fn a_claimed_size_does_not_tell_that_chatty_is_locked() {
        for locked in [false, true] {
            let (dir, recorder, history) = (tempfile::tempdir().unwrap(), Arc::new(Recorder::default()), SentLately::default());
            let limits = InboxLimits { keep_free: 0, ..InboxLimits::default() };
            let mut inbox = FileInbox::saving(Arc::new(SavesHere::new(dir.path().join("in"), HOUR)), recorder, limits);
            inbox = inbox.counting_in(history.clone());
            history.lock().unwrap().set_locked(locked);
            for id in [1, 2] {
                let size = 600 << 20;
                let data = vec![7; CHUNK_SIZE as usize];
                let name = format!("{id}.bin");
                let part = FilePart { transfer: [id; 16], name, size, index: 0, count: size.div_ceil(CHUNK_SIZE), digest: None, data };
                assert_eq!(inbox.receive("bob", &part, None), Fate::OnItsWay, "locked: {locked}");
            }
            assert!(inbox.take_unwanted().is_empty());
        }
    }

    #[tokio::test]
    async fn a_new_connection_starts_no_new_hour() {
        let limits = InboxLimits { files_per_hour: 2, keep_free: 0, ..InboxLimits::default() };
        let (dir, recorder, history) = (tempfile::tempdir().unwrap(), Arc::new(Recorder::default()), SentLately::default());
        for i in 0..10 {
            // Each file over a link of its own, with an inbox of its own, as in relay-free mode.
            let mut inbox = FileInbox::new(dir.path().join("in"), recorder.clone(), limits).counting_in(history.clone());
            for part in parts_of(b"hello", &format!("{i}.txt")) {
                inbox.receive("bob", &part, None);
            }
        }
        assert_eq!(recorder.files.lock().unwrap().len(), 2);
        assert_eq!(recorder.notices.lock().unwrap().len(), REFUSALS_PER_MINUTE as usize + 1);
        // the last: no more are shown
    }

    #[tokio::test]
    async fn each_friend_has_an_hourly_budget() {
        let (_dir, recorder, mut inbox) = make_inbox(InboxLimits { files_per_hour: 2, ..InboxLimits::default() });
        for i in 0..3 {
            for part in parts_of(b"hello", &format!("{i}.txt")) {
                inbox.receive("bob", &part, None);
            }
        }
        for part in parts_of(b"hello", "c.txt") {
            inbox.receive("carol", &part, None);
        }
        assert_eq!(recorder.files.lock().unwrap().len(), 3);
        let notices = recorder.notices.lock().unwrap().clone();
        assert_eq!(notices.len(), 1);
        assert!(notices[0].contains("bob has sent you 2 files (10 bytes) in the last hour"), "{notices:?}");

        let (_dir, recorder, mut inbox) = make_inbox(InboxLimits { bytes_per_hour: 12, ..InboxLimits::default() });
        for i in 0..3 {
            for part in parts_of(b"hello", &format!("{i}.txt")) {
                inbox.receive("bob", &part, None);
            }
        }
        assert_eq!(recorder.files.lock().unwrap().len(), 2);
        assert!(recorder.notices.lock().unwrap()[0].contains("the most you accept"));
    }

    #[tokio::test]
    async fn refusals_are_told_a_few_times_a_minute() {
        let (_dir, recorder, mut inbox) = make_inbox(InboxLimits { max_size: 1, ..InboxLimits::default() });
        for i in 0..20 {
            inbox.receive("bob", &parts_of(b"too big", &format!("{i}.txt"))[0], None);
        }
        inbox.receive("carol", &parts_of(b"too big", "c.txt")[0], None);
        let notices = recorder.notices.lock().unwrap().clone();
        assert_eq!(notices.len(), REFUSALS_PER_MINUTE as usize + 2, "{notices:?}");
        assert!(notices[REFUSALS_PER_MINUTE as usize].contains("will not be told for a minute"));
        assert!(notices.last().unwrap().contains("from carol"));
    }

    #[tokio::test]
    async fn files_go_into_their_senders_folder_and_defused_names_are_told() {
        let (dir, recorder, mut inbox) = make_inbox(InboxLimits::default());
        for part in parts_of(b"MZ", "setup.exe") {
            inbox.receive("bob", &part, None);
        }
        assert_eq!(folder_names(&dir), ["bob/setup.exe_"]);
        let notices = recorder.notices.lock().unwrap().clone();
        assert!(notices[0].contains("setup.exe_ from bob") && notices[0].contains("runs nothing"), "{notices:?}");
        // A name that is not a contact's never becomes a path.
        inbox.receive("../evil", &parts_of(b"x", "x.txt")[0], None);
        assert!(recorder.notices.lock().unwrap()[1].contains("not a contact's name"));
        assert_eq!(folder_names(&dir), ["bob/setup.exe_"]);
    }

    #[cfg(unix)]
    #[test]
    fn stale_parts_are_swept_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("in");
        fs::create_dir_all(folder.join("bob")).unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(3600);
        let make = |path: PathBuf, stale: bool| {
            let file = File::create(&path).unwrap();
            if stale {
                file.set_modified(old).unwrap();
            }
            path
        };
        let stale = make(folder.join("bob/.chatty-a1B2c3.part"), true);
        let stale_top = make(folder.join(".chatty-zzzzzz.part"), true);
        let fresh = make(folder.join("bob/.chatty-q1w2e3.part"), false);
        let other = make(folder.join("bob/.chatty-a1B2c3.partial"), true);
        let user_file = make(folder.join("bob/notes.part"), true);
        let empty = make(folder.join("bob/photo.jpg"), true);
        // A symlink with the right name, to an old file elsewhere: neither is touched.
        let outside = make(dir.path().join(".chatty-target.part"), true);
        let link = folder.join("bob/.chatty-l1nk00.part");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        // A symlinked folder is not looked into.
        fs::create_dir(dir.path().join("elsewhere")).unwrap();
        let hidden = make(dir.path().join("elsewhere/.chatty-h1dden.part"), true);
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), folder.join("carol")).unwrap();

        FileInbox::new(&folder, Arc::new(Recorder::default()), InboxLimits::default());
        assert!(!stale.exists() && !stale_top.exists());
        for kept in [&fresh, &other, &user_file, &empty, &outside, &hidden] {
            assert!(kept.exists(), "{}", kept.display());
        }
        assert!(fs::symlink_metadata(&link).is_ok());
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

    #[test]
    fn photos_are_sent_clean_and_other_files_only_if_you_insist() {
        use crate::clean::tests::{jpeg_photo, png_photo, webp_photo};
        let dir = tempfile::tempdir().unwrap();
        let save = |name: &str, data: &[u8]| {
            let path = dir.path().join(name);
            fs::write(&path, data).unwrap();
            path
        };
        let sent = |file: &OutgoingFile| file.parts().unwrap().flat_map(|p| p.unwrap().data).collect::<Vec<u8>>();

        // By content, whatever the file is called; insisting changes nothing.
        for (photo, name) in [(jpeg_photo(6), "photo.jpg"), (png_photo(6), "photo.png"), (webp_photo(6), "photo.webp")] {
            let path = save("Anna in Vilnius.pdf", &photo);
            for insist in [false, true] {
                let file = OutgoingFile::for_sending(&path, MAX_FILE_SIZE, insist).unwrap();
                assert_eq!((file.name.as_str(), file.cleaned), (name, true));
                let clean = clean::clean(Kind::of(&photo).unwrap(), &photo).unwrap();
                assert_eq!((sent(&file), file.size), (clean.clone(), clean.len() as u64));
                assert!(file.parts().unwrap().all(|p| p.unwrap().name == name));
            }
        }

        let other = save("Anna CV.PDF", b"%PDF-1.7 by Anna");
        let damaged = save("IMG_2041.JPG", &jpeg_photo(1)[..200]);
        for (path, reason, name) in [(&other, "only JPEG, PNG and WebP", "file.pdf"), (&damaged, "damaged", "file.jpg")] {
            let refused = OutgoingFile::for_sending(path, MAX_FILE_SIZE, false).unwrap_err().0;
            assert!(refused.contains(reason) && refused.contains("/send!"), "{refused}");
            let file = OutgoingFile::for_sending(path, MAX_FILE_SIZE, true).unwrap();
            assert_eq!((file.name.as_str(), file.cleaned), (name, false));
            assert_eq!(sent(&file), fs::read(path).unwrap());
        }
        assert!(OutgoingFile::for_sending(&other, 5, true).unwrap_err().0.contains("you can send files up to"));
    }

    #[test]
    fn a_friend_can_send_more_than_a_thousand_photos() {
        let dir = tempfile::tempdir().unwrap();
        for _ in 0..1005 {
            persist_new(tempfile::NamedTempFile::new_in(dir.path()).unwrap(), dir.path(), "photo.jpg").unwrap();
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1005);
        assert!(dir.path().join("photo (999).jpg").exists());
    }

    #[test]
    fn names_that_say_nothing() {
        for (name, neutral) in [
            ("Anna CV.pdf", "file.pdf"),
            ("anna.tar.gz", "file.gz"),
            ("anna", "file"),
            ("cv.anna-petraite", "file"),
            ("cv.anna", "file"),
            ("Letter to Dr.Smith", "file"),
            ("cv.\u{e4}", "file"),
        ] {
            assert_eq!(neutral_name(name), neutral);
        }
    }

    #[test]
    fn a_file_that_takes_its_name_is_not_sent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.bin");
        let data: Vec<u8> = (0..THREE_PARTS).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &data).unwrap();
        let file = OutgoingFile::open(&path, MAX_FILE_SIZE).unwrap();
        // Another file takes its name.
        fs::rename(&path, dir.path().join("old.bin")).unwrap();
        fs::write(&path, b"another").unwrap();
        // Two friends get it at once, from the one open file.
        let (mut bob, mut carol) = (file.parts().unwrap(), file.parts().unwrap());
        let (mut to_bob, mut to_carol) = (Vec::new(), Vec::new());
        while let (Some(b), Some(c)) = (bob.next(), carol.next()) {
            to_bob.extend(b.unwrap().data);
            to_carol.extend(c.unwrap().data);
        }
        assert!(to_bob == data && to_carol == data);
    }
}
