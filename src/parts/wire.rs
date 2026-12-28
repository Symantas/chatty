// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What Chatty's parts say to each other, byte by byte.
//!
//! A message is its type (one byte), the length of the rest (four), and the rest: numbers with the
//! lowest byte first, and text with its length before it. Nothing is longer than [`Wire::MAX`]. A message
//! that is not exactly as it should be is refused, and its sender with it: Chatty's own never send one.
//!
//! What comes from the network part may be a stranger's by now. So it has no words, only numbers from a
//! list, and its names are checked here, before anything else sees them.

use std::fmt;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::clean::Kind;
use crate::crypto::{Certificate, Proof, KEY_SIZE};
use crate::files::{Look, NotSaved};
use crate::integrity::Finding;
use crate::logging::Level;
use crate::protocol::{check_server_name, check_username, printable};
use crate::tor::{Memory, Place};
use crate::tor_auth::{Access, ClientSecret};
use crate::triggers::{Watching, Why};

pub const HEADER: usize = 5;
/// After the header, for most: an inbox's certificate and key are the longest.
pub const MAX_BODY: usize = 16 * 1024;
/// The longest text that is shown to you, in characters.
const MAX_WORDS: usize = 1000;
/// The most lines of a text that is shown to you.
const MAX_LINES: usize = 100;
/// The longest path of a file, in bytes: Linux takes none that is longer.
const MAX_ANY_PATH: usize = 4096;
/// The longest certificate or key, in bytes.
const MAX_PEM: usize = 7 * 1024;

/// A message that no part of Chatty sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a part of Chatty said something that no Chatty says")
    }
}

impl std::error::Error for Malformed {}

/// All that one part says to one other.
pub trait Wire: Sized {
    /// After the header, at most.
    const MAX: usize = MAX_BODY;

    fn kind(&self) -> u8;
    fn write(&self, out: &mut Out);
    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed>;
    /// Whether something is handed over with it: one end of a stream, or what takes connections.
    fn hands_over(&self) -> bool {
        false
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Out(Zeroizing::new(vec![self.kind(), 0, 0, 0, 0]));
        self.write(&mut out);
        let length = (out.0.len() - HEADER) as u32;
        out.0[1..HEADER].copy_from_slice(&length.to_le_bytes());
        out.0
    }

    /// One whole message, and nothing after it.
    fn decode(message: &[u8]) -> Result<Self, Malformed> {
        let (header, body) = message.split_first_chunk::<HEADER>().ok_or(Malformed)?;
        let [kind, length @ ..] = *header;
        if u32::from_le_bytes(length) as usize != body.len() || body.len() > Self::MAX {
            return Err(Malformed);
        }
        let mut body = In(body);
        let read = Self::read(kind, &mut body)?;
        body.0.is_empty().then_some(read).ok_or(Malformed)
    }
}

/// A message as it is written.
pub struct Out(Zeroizing<Vec<u8>>);

impl Out {
    fn byte(&mut self, value: u8) {
        self.0.push(value);
    }

    fn port(&mut self, value: u16) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn number(&mut self, value: u32) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn long(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn path(&mut self, path: &Path) {
        self.bytes(path.as_os_str().as_encoded_bytes());
    }

    fn fixed(&mut self, value: &[u8]) {
        self.0.extend_from_slice(value);
    }

    fn bytes(&mut self, value: &[u8]) {
        self.number(value.len() as u32);
        self.fixed(value);
    }

    fn words(&mut self, value: &str) {
        self.bytes(printable(value, MAX_WORDS).as_bytes());
    }

    fn list<'a, T: 'a>(&mut self, all: impl IntoIterator<Item = &'a T, IntoIter: ExactSizeIterator>, each: impl Fn(&mut Out, &T)) {
        let all = all.into_iter();
        self.number(all.len() as u32);
        all.for_each(|one| each(self, one));
    }

    /// Several lines. (Not `str::lines`, which forgets an empty one at the end.)
    fn lines(&mut self, value: &str) {
        self.list(&value.split('\n').take(MAX_LINES).collect::<Vec<_>>(), |out, line| out.words(line));
    }

    fn maybe<const N: usize>(&mut self, value: &Option<[u8; N]>) {
        self.byte(value.is_some().into());
        if let Some(value) = value {
            self.fixed(value);
        }
    }
}

/// What is left to read of a message.
pub struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Malformed> {
        let (taken, rest) = self.0.split_at_checked(length).ok_or(Malformed)?;
        self.0 = rest;
        Ok(taken)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        self.take(N)?.try_into().map_err(|_| Malformed)
    }

    fn byte(&mut self) -> Result<u8, Malformed> {
        self.fixed::<1>().map(|[value]| value)
    }

    fn yes(&mut self) -> Result<bool, Malformed> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed),
        }
    }

    fn port(&mut self) -> Result<u16, Malformed> {
        self.fixed().map(u16::from_le_bytes)
    }

    fn number(&mut self) -> Result<u32, Malformed> {
        self.fixed().map(u32::from_le_bytes)
    }

    fn long(&mut self) -> Result<u64, Malformed> {
        self.fixed().map(u64::from_le_bytes)
    }

    fn path(&mut self) -> Result<PathBuf, Malformed> {
        let path = self.bytes(MAX_ANY_PATH)?;
        if path.is_empty() || path.contains(&0) {
            return Err(Malformed);
        }
        #[cfg(unix)]
        return Ok(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(path).into());
        #[cfg(not(unix))]
        std::str::from_utf8(path).map(PathBuf::from).map_err(|_| Malformed)
    }

    fn bytes(&mut self, max: usize) -> Result<&'a [u8], Malformed> {
        let length = self.number()? as usize;
        if length > max {
            return Err(Malformed);
        }
        self.take(length)
    }

    fn text(&mut self, max: usize) -> Result<&'a str, Malformed> {
        std::str::from_utf8(self.bytes(max)?).map_err(|_| Malformed)
    }

    fn words(&mut self) -> Result<String, Malformed> {
        Ok(printable(self.text(MAX_BODY)?, MAX_WORDS))
    }

    /// (Each takes a byte at least, so nothing is set aside for more than there can be.)
    fn list<T, C: FromIterator<T>>(&mut self, each: impl Fn(&mut Self) -> Result<T, Malformed>) -> Result<C, Malformed> {
        let count = self.number()?;
        if count as usize > self.0.len() {
            return Err(Malformed);
        }
        (0..count).map(|_| each(self)).collect()
    }

    fn lines(&mut self) -> Result<String, Malformed> {
        let lines: Vec<String> = self.list(Self::words)?;
        if lines.len() > MAX_LINES {
            return Err(Malformed);
        }
        Ok(lines.join("\n"))
    }

    fn username(&mut self) -> Result<String, Malformed> {
        let name = self.text(crate::protocol::MAX_USERNAME)?;
        check_username("name", name).map_err(|_| Malformed)?;
        Ok(name.to_owned())
    }

    fn host(&mut self) -> Result<String, Malformed> {
        let host = self.text(crate::protocol::MAX_SERVER_NAME)?;
        check_server_name("host", host).map_err(|_| Malformed)?;
        Ok(host.to_owned())
    }

    fn maybe<const N: usize>(&mut self) -> Result<Option<[u8; N]>, Malformed> {
        Ok(if self.yes()? { Some(self.fixed()?) } else { None })
    }
}

/// Tells the answers to several questions apart.
pub type Id = u32;

/// The key holder to the network part.
pub enum ToNetwork {
    /// First of all, and once: run this inbox.
    Start {
        /// Its onion address.
        host: String,
        /// You.
        username: String,
        owner: [u8; KEY_SIZE],
        certificate: Vec<u8>,
        key: Zeroizing<Vec<u8>>,
    },
    /// Connect to a friend's inbox with this certificate, and carry it over the stream that comes with this.
    Dial { id: Id, host: String, port: u16, pin: [u8; 32], timeout_ms: u32 },
    /// Let the stream that comes with this into your own inbox. `binding` ties the login to it.
    Home { binding: [u8; 32] },
    /// The answer to [`FromNetwork::Sign`]. None: it asked too often, or the helper key has run out.
    Signed { id: Id, proof: Option<Proof> },
    /// The answer to [`FromNetwork::Member`].
    Member { id: Id, yes: bool },
    /// Close every connection.
    Stop,
    /// Say [`FromNetwork::Alive`].
    Alive,
}

impl Wire for ToNetwork {
    fn kind(&self) -> u8 {
        match self {
            ToNetwork::Start { .. } => 1,
            ToNetwork::Dial { .. } => 2,
            ToNetwork::Home { .. } => 3,
            ToNetwork::Signed { .. } => 4,
            ToNetwork::Member { .. } => 5,
            ToNetwork::Stop => 6,
            ToNetwork::Alive => 7,
        }
    }

    fn hands_over(&self) -> bool {
        matches!(self, ToNetwork::Dial { .. } | ToNetwork::Home { .. })
    }

    fn write(&self, out: &mut Out) {
        match self {
            ToNetwork::Start { host, username, owner, certificate, key } => {
                out.bytes(host.as_bytes());
                out.bytes(username.as_bytes());
                out.fixed(owner);
                out.bytes(certificate);
                out.bytes(key);
            }
            ToNetwork::Dial { id, host, port, pin, timeout_ms } => {
                out.number(*id);
                out.bytes(host.as_bytes());
                out.port(*port);
                out.fixed(pin);
                out.number(*timeout_ms);
            }
            ToNetwork::Home { binding } => out.fixed(binding),
            ToNetwork::Signed { id, proof } => {
                out.number(*id);
                out.maybe(&proof.map(|proof| *proof.certificate.as_bytes()));
                out.maybe(&proof.map(|proof| proof.signature));
            }
            ToNetwork::Member { id, yes } => {
                out.number(*id);
                out.byte((*yes).into());
            }
            ToNetwork::Stop | ToNetwork::Alive => {}
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => ToNetwork::Start {
                host: body.host()?,
                username: body.username()?,
                owner: body.fixed()?,
                certificate: body.bytes(MAX_PEM)?.to_vec(),
                key: Zeroizing::new(body.bytes(MAX_PEM)?.to_vec()),
            },
            2 => ToNetwork::Dial {
                id: body.number()?,
                host: body.host()?,
                port: body.port()?,
                pin: body.fixed()?,
                timeout_ms: body.number()?,
            },
            3 => ToNetwork::Home { binding: body.fixed()? },
            4 => ToNetwork::Signed {
                id: body.number()?,
                proof: match (body.maybe()?, body.maybe()?) {
                    (Some(certificate), Some(signature)) => Some(Proof { certificate: Certificate::from_bytes(certificate), signature }),
                    (None, None) => None,
                    _ => return Err(Malformed),
                },
            },
            5 => ToNetwork::Member { id: body.number()?, yes: body.yes()? },
            6 => ToNetwork::Stop,
            7 => ToNetwork::Alive,
            _ => return Err(Malformed),
        })
    }
}

/// What the network part may have you told, and no other words: it could have been broken into, and would
/// ask for your passphrase. The key holder has the words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// A friend's Chatty did not take its messages, and was let go.
    NotReading,
    /// Something that is not Tor was at your inbox.
    NotFromTor,
    TooOften,
    /// So many more were turned away.
    MoreRefused(u32),
    /// Any other warning.
    Other,
}

/// Why the network part did not connect. Again, no words of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotOpen {
    Refused,
    PinMismatch,
    UnknownCertificate,
    /// They don't let you find their address.
    NotInvited,
    Other,
}

/// The network part to the key holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromNetwork {
    /// Your inbox runs.
    Started,
    /// It does not.
    Failed,
    /// Connected as [`ToNetwork::Dial`] asked: the stream leads there. `binding` ties the login to it.
    Open {
        id: Id,
        binding: [u8; 32],
    },
    /// Not connected.
    NotOpen {
        id: Id,
        why: NotOpen,
    },
    /// A visitor knows whose inbox this is: sign that it is yours, over this connection and these two
    /// random numbers. The key holder puts everything else into it itself.
    Sign {
        id: Id,
        binding: [u8; 32],
        theirs: [u8; 32],
        ours: [u8; 32],
    },
    /// Is this one, with this key, among those you let in?
    Member {
        id: Id,
        name: String,
        key: [u8; KEY_SIZE],
    },
    /// Someone is at your inbox now, or no more.
    Presence {
        name: String,
        online: bool,
    },
    Notice(Notice),
    /// As [`ToNetwork::Stop`] asked.
    Stopped,
    /// As [`ToNetwork::Alive`] asked.
    Alive,
}

const REASONS: [NotOpen; 5] = [NotOpen::Refused, NotOpen::PinMismatch, NotOpen::UnknownCertificate, NotOpen::NotInvited, NotOpen::Other];

/// Which of `all` it is.
fn place<T: PartialEq>(all: &[T], one: &T) -> u8 {
    all.iter().position(|each| each == one).unwrap_or(all.len() - 1) as u8
}

impl Wire for FromNetwork {
    fn kind(&self) -> u8 {
        match self {
            FromNetwork::Started => 1,
            FromNetwork::Failed => 2,
            FromNetwork::Open { .. } => 3,
            FromNetwork::NotOpen { .. } => 4,
            FromNetwork::Sign { .. } => 5,
            FromNetwork::Member { .. } => 6,
            FromNetwork::Presence { .. } => 7,
            FromNetwork::Notice(_) => 8,
            FromNetwork::Stopped => 9,
            FromNetwork::Alive => 10,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            FromNetwork::Started | FromNetwork::Failed | FromNetwork::Stopped | FromNetwork::Alive => {}
            FromNetwork::Open { id, binding } => {
                out.number(*id);
                out.fixed(binding);
            }
            FromNetwork::NotOpen { id, why } => {
                out.number(*id);
                out.byte(place(&REASONS, why));
            }
            FromNetwork::Sign { id, binding, theirs, ours } => {
                out.number(*id);
                [binding, theirs, ours].into_iter().for_each(|value| out.fixed(value));
            }
            FromNetwork::Member { id, name, key } => {
                out.number(*id);
                out.bytes(name.as_bytes());
                out.fixed(key);
            }
            FromNetwork::Presence { name, online } => {
                out.bytes(name.as_bytes());
                out.byte((*online).into());
            }
            FromNetwork::Notice(notice) => {
                let (which, many) = match notice {
                    Notice::NotReading => (1, 0),
                    Notice::NotFromTor => (2, 0),
                    Notice::TooOften => (3, 0),
                    Notice::MoreRefused(many) => (4, *many),
                    Notice::Other => (5, 0),
                };
                out.byte(which);
                out.number(many);
            }
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => FromNetwork::Started,
            2 => FromNetwork::Failed,
            3 => FromNetwork::Open { id: body.number()?, binding: body.fixed()? },
            4 => FromNetwork::NotOpen { id: body.number()?, why: *REASONS.get(usize::from(body.byte()?)).ok_or(Malformed)? },
            5 => FromNetwork::Sign { id: body.number()?, binding: body.fixed()?, theirs: body.fixed()?, ours: body.fixed()? },
            6 => FromNetwork::Member { id: body.number()?, name: body.username()?, key: body.fixed()? },
            7 => FromNetwork::Presence { name: body.username()?, online: body.yes()? },
            8 => FromNetwork::Notice(match (body.byte()?, body.number()?) {
                (1, 0) => Notice::NotReading,
                (2, 0) => Notice::NotFromTor,
                (3, 0) => Notice::TooOften,
                (4, many) => Notice::MoreRefused(many),
                (5, 0) => Notice::Other,
                _ => return Err(Malformed),
            }),
            9 => FromNetwork::Stopped,
            10 => FromNetwork::Alive,
            _ => return Err(Malformed),
        })
    }
}

/// The key holder to the launcher. Each gets one answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToLauncher {
    /// Open the place where your inbox takes connections from Tor, and give it to the network part.
    Listen { place: Place },
    /// Chatty's own Tor takes connections here now. None: there is no Tor.
    TorAt { place: Option<Place> },
    /// Nothing but an answer: whether it still does its work.
    Alive,
    /// Open the file that you want to send, and give it to the part that handles files, as `id`. That one reads it
    /// out to the key holder, which can so read any file that you can: the launcher can't tell what you typed.
    ToSend { id: Id, path: PathBuf },
    /// First of all, and once: what holds for the whole chat.
    Begin(Begin),
    /// Whether a debugger is a reason to erase your keys from the disk too (`chatty guard erase`).
    EraseOnDebugger(bool),
    /// Which of your other profiles are online.
    Beside,
    /// Look at your other programs now, before you unlock your keys next to them.
    Look,
}

/// What the launcher is told before the key holder gives up all that it needs no more. Later, nobody can
/// have it use another folder, or other bridges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Begin {
    /// Your Chatty folder.
    pub home: PathBuf,
    /// The bridges that you set, a line each, or why they can't be used. Empty: you set none.
    pub bridges: Result<String, String>,
    /// Your signed store says that Chatty has a Tor of its own here.
    pub own_tor: bool,
    /// You allowed Chatty to look at your other programs.
    pub looks: bool,
}

/// The longest path of a socket file, in bytes: Linux has no room for more.
#[cfg(unix)]
const MAX_PATH: usize = 107;

/// A place is on this computer, whatever is said of it.
fn write_place(place: &Place, out: &mut Out) {
    match place {
        Place::Port(address) => {
            out.byte(1);
            out.port(address.port());
        }
        #[cfg(unix)]
        Place::Socket(path) => {
            out.byte(2);
            out.bytes(std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()));
        }
    }
}

fn read_place(kind: u8, body: &mut In<'_>) -> Result<Place, Malformed> {
    match kind {
        1 => Ok(Place::here(body.port()?)),
        #[cfg(unix)]
        2 => {
            let path: &std::ffi::OsStr = std::os::unix::ffi::OsStrExt::from_bytes(body.bytes(MAX_PATH)?);
            let path = std::path::Path::new(path);
            // One of the two that Chatty makes, and no other program's.
            let known = path.file_name().and_then(|name| name.to_str()).is_some_and(crate::tor::is_socket_file);
            (path.is_absolute() && known).then(|| Place::Socket(path.to_owned())).ok_or(Malformed)
        }
        _ => Err(Malformed),
    }
}

/// All your bridges, in bytes: more than their file may have.
const MAX_BRIDGES: usize = 64 * 1024;

impl Wire for ToLauncher {
    const MAX: usize = MAX_BRIDGES + 2 * MAX_ANY_PATH;

    fn kind(&self) -> u8 {
        match self {
            ToLauncher::Listen { .. } => 1,
            ToLauncher::TorAt { .. } => 2,
            ToLauncher::Alive => 3,
            ToLauncher::ToSend { .. } => 4,
            ToLauncher::Begin(_) => 5,
            ToLauncher::EraseOnDebugger(_) => 6,
            ToLauncher::Beside => 7,
            ToLauncher::Look => 8,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            ToLauncher::Listen { place } | ToLauncher::TorAt { place: Some(place) } => write_place(place, out),
            ToLauncher::TorAt { place: None } => out.byte(0),
            ToLauncher::Alive | ToLauncher::Beside | ToLauncher::Look => {}
            ToLauncher::ToSend { id, path } => {
                out.number(*id);
                out.path(path);
            }
            ToLauncher::Begin(Begin { home, bridges, own_tor, looks }) => {
                out.path(home);
                out.byte(bridges.is_ok().into());
                match bridges {
                    Ok(lines) => out.bytes(lines.as_bytes()),
                    Err(why) => out.words(why),
                }
                out.byte((*own_tor).into());
                out.byte((*looks).into());
            }
            ToLauncher::EraseOnDebugger(yes) => out.byte((*yes).into()),
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        match kind {
            3 => return Ok(ToLauncher::Alive),
            4 => return Ok(ToLauncher::ToSend { id: body.number()?, path: body.path()? }),
            5 => {
                let home = body.path()?;
                let bridges = if body.yes()? { Ok(body.text(MAX_BRIDGES)?.to_owned()) } else { Err(body.words()?) };
                return Ok(ToLauncher::Begin(Begin { home, bridges, own_tor: body.yes()?, looks: body.yes()? }));
            }
            6 => return Ok(ToLauncher::EraseOnDebugger(body.yes()?)),
            7 => return Ok(ToLauncher::Beside),
            8 => return Ok(ToLauncher::Look),
            _ => {}
        }
        let place = body.byte()?;
        Ok(match (kind, place) {
            (1, place) => ToLauncher::Listen { place: read_place(place, body)? },
            (2, 0) => ToLauncher::TorAt { place: None },
            (2, place) => ToLauncher::TorAt { place: Some(read_place(place, body)?) },
            _ => return Err(Malformed),
        })
    }
}

/// The launcher's answers to the key holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromLauncher {
    Done,
    /// It is open, here.
    Listening {
        place: Place,
    },
    /// The file is open, and so large.
    Opened {
        size: u64,
    },
    Failed {
        why: String,
    },
    /// The processes of this chat: the launcher, the network part, and the one that handles files.
    Begun {
        parts: [u32; 3],
    },
    /// These profiles are online.
    Beside {
        names: Vec<String>,
    },
    /// What it found just now.
    Looked {
        findings: Vec<Finding>,
    },
}

impl Wire for FromLauncher {
    const MAX: usize = MAX_LONG;

    fn kind(&self) -> u8 {
        match self {
            FromLauncher::Done => 1,
            FromLauncher::Listening { .. } => 2,
            FromLauncher::Failed { .. } => 3,
            FromLauncher::Opened { .. } => 4,
            FromLauncher::Begun { .. } => 5,
            FromLauncher::Beside { .. } => 6,
            FromLauncher::Looked { .. } => 7,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            FromLauncher::Done => {}
            FromLauncher::Listening { place } => write_place(place, out),
            FromLauncher::Failed { why } => out.words(why),
            FromLauncher::Opened { size } => out.long(*size),
            FromLauncher::Begun { parts } => parts.iter().for_each(|pid| out.number(*pid)),
            FromLauncher::Beside { names } => out.list(names, |out, name| out.words(name)),
            FromLauncher::Looked { findings } => out.findings(findings),
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => FromLauncher::Done,
            2 => {
                let place = body.byte()?;
                FromLauncher::Listening { place: read_place(place, body)? }
            }
            3 => FromLauncher::Failed { why: body.words()? },
            4 => FromLauncher::Opened { size: body.long()? },
            5 => FromLauncher::Begun { parts: [body.number()?, body.number()?, body.number()?] },
            6 => FromLauncher::Beside { names: body.list(In::words)? },
            7 => FromLauncher::Looked { findings: body.findings()? },
            _ => return Err(Malformed),
        })
    }
}

/// The key holder to the launcher, about Chatty's own Tor. Each gets one answer.
#[derive(Debug, PartialEq)]
pub enum TorAsks {
    /// Start it, for your inbox at this port. None: nobody can reach you.
    Start {
        port: Option<u16>,
        access: Access,
    },
    /// Does it still run? And who has access now, if that changed.
    Look {
        access: Option<Access>,
    },
    Stop,
}

/// Who may find you, whom you can find, and the secret for it.
fn write_access(access: &Access, out: &mut Out) {
    out.list(&access.friends, |out, key| out.fixed(key));
    out.list(&access.inboxes, |out, host| out.bytes(host.as_bytes()));
    out.byte(access.secret.is_some().into());
    if let Some(secret) = &access.secret {
        secret.with(|secret| out.fixed(secret));
    }
}

fn read_access(body: &mut In<'_>) -> Result<Access, Malformed> {
    let (friends, inboxes) = (body.list(In::fixed)?, body.list(In::host)?);
    let secret = if body.yes()? {
        let bytes: &[u8; 32] = body.take(32)?.try_into().map_err(|_| Malformed)?;
        Some(std::sync::Arc::new(ClientSecret::new(|secret| secret.copy_from_slice(bytes))))
    } else {
        None
    };
    Ok(Access { friends, inboxes, secret })
}

/// The longest message that this system lets go over a link as it is set up, or nearly.
const MAX_LONG: usize = 200 * 1024;

impl Wire for TorAsks {
    /// More friends than an onion service can have.
    const MAX: usize = MAX_LONG;

    fn kind(&self) -> u8 {
        match self {
            TorAsks::Start { .. } => 1,
            TorAsks::Look { .. } => 2,
            TorAsks::Stop => 3,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            TorAsks::Start { port, access } => {
                out.byte(port.is_some().into());
                port.iter().for_each(|port| out.port(*port));
                write_access(access, out);
            }
            TorAsks::Look { access } => {
                out.byte(access.is_some().into());
                access.iter().for_each(|access| write_access(access, out));
            }
            TorAsks::Stop => {}
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => TorAsks::Start { port: if body.yes()? { Some(body.port()?) } else { None }, access: read_access(body)? },
            2 => TorAsks::Look { access: if body.yes()? { Some(read_access(body)?) } else { None } },
            3 => TorAsks::Stop,
            _ => return Err(Malformed),
        })
    }
}

/// Which Tor it is, and whether others can read its memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorIs {
    pub path: PathBuf,
    /// Chatty's own, whose files it knows.
    pub own: bool,
    pub memory: Memory,
}

impl TorIs {
    fn write(&self, out: &mut Out) {
        out.path(&self.path);
        out.byte(self.own.into());
        let (which, why) = match &self.memory {
            Memory::Closed => (0, ""),
            Memory::Open(why) => (1, why.as_str()),
            Memory::NotHere(why) => (2, why.as_str()),
        };
        out.byte(which);
        out.words(why);
    }

    fn read(body: &mut In<'_>) -> Result<TorIs, Malformed> {
        let (path, own) = (body.path()?, body.yes()?);
        let memory = match (body.byte()?, body.words()?) {
            (0, why) if why.is_empty() => Memory::Closed,
            (1, why) => Memory::Open(why),
            (2, why) => Memory::NotHere(why),
            _ => return Err(Malformed),
        };
        Ok(TorIs { path, own, memory })
    }
}

/// The launcher to the key holder, about Tor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorSays {
    /// Your onion address (empty: nobody can reach you), and where Tor takes connections.
    Started {
        address: String,
        place: Place,
        tor: TorIs,
    },
    /// How often it was started again so far, and what there is to tell since the last answer.
    Runs {
        restarts: u32,
        tor: TorIs,
        log: Vec<(Level, String)>,
    },
    Stopped,
    Failed {
        why: String,
    },
}

const LEVELS: [Level; 4] = [Level::Debug, Level::Info, Level::Warning, Level::Error];

impl Wire for TorSays {
    const MAX: usize = MAX_LONG;

    fn kind(&self) -> u8 {
        match self {
            TorSays::Started { .. } => 1,
            TorSays::Runs { .. } => 2,
            TorSays::Stopped => 3,
            TorSays::Failed { .. } => 4,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            TorSays::Started { address, place, tor } => {
                out.bytes(address.as_bytes());
                write_place(place, out);
                tor.write(out);
            }
            TorSays::Runs { restarts, tor, log } => {
                out.number(*restarts);
                tor.write(out);
                out.list(log, |out, (level, text)| {
                    out.byte(place(&LEVELS, level));
                    out.words(text);
                });
            }
            TorSays::Stopped => {}
            TorSays::Failed { why } => out.lines(why),
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => {
                let address = body.text(crate::protocol::MAX_SERVER_NAME)?;
                if !address.is_empty() {
                    check_server_name("host", address).map_err(|_| Malformed)?;
                }
                let place = body.byte()?;
                TorSays::Started { address: address.to_owned(), place: read_place(place, body)?, tor: TorIs::read(body)? }
            }
            2 => TorSays::Runs {
                restarts: body.number()?,
                tor: TorIs::read(body)?,
                log: body.list(|body| Ok((*LEVELS.get(usize::from(body.byte()?)).ok_or(Malformed)?, body.words()?)))?,
            },
            3 => TorSays::Stopped,
            4 => TorSays::Failed { why: body.lines()? },
            _ => return Err(Malformed),
        })
    }
}

/// What Chatty keeps in the OS keyring. No other program's entries can be asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Which contact list is the newest (`keystore`).
    Anchor,
    /// The secret that ties your key to this computer (`vault`).
    Secret,
}

const KEPT: [Kept; 2] = [Kept::Anchor, Kept::Secret];

/// The key holder to the launcher, about the OS keyring.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyringAsks {
    Get { of: Kept, name: String },
    Set { of: Kept, name: String, value: Zeroizing<Vec<u8>> },
    Remove { of: Kept, name: String },
}

/// The longest name of an entry (it may have a path in it), and the longest value.
const MAX_NAME: usize = MAX_ANY_PATH + 64;
const MAX_VALUE: usize = 1024;

impl Wire for KeyringAsks {
    fn kind(&self) -> u8 {
        match self {
            KeyringAsks::Get { .. } => 1,
            KeyringAsks::Set { .. } => 2,
            KeyringAsks::Remove { .. } => 3,
        }
    }

    fn write(&self, out: &mut Out) {
        let (KeyringAsks::Get { of, name } | KeyringAsks::Set { of, name, .. } | KeyringAsks::Remove { of, name }) = self;
        out.byte(place(&KEPT, of));
        out.bytes(name.as_bytes());
        if let KeyringAsks::Set { value, .. } = self {
            out.bytes(value);
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        let of = *KEPT.get(usize::from(body.byte()?)).ok_or(Malformed)?;
        let name = body.text(MAX_NAME)?.to_owned();
        Ok(match kind {
            1 => KeyringAsks::Get { of, name },
            2 => KeyringAsks::Set { of, name, value: Zeroizing::new(body.bytes(MAX_VALUE)?.to_vec()) },
            3 => KeyringAsks::Remove { of, name },
            _ => return Err(Malformed),
        })
    }
}

/// The launcher to the key holder, about the keyring.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyringSays {
    Done,
    Value(Zeroizing<Vec<u8>>),
    /// It has no such entry.
    Nothing,
    /// There is no keyring (any more).
    Missing,
    Failed {
        why: String,
    },
}

impl Wire for KeyringSays {
    fn kind(&self) -> u8 {
        match self {
            KeyringSays::Done => 1,
            KeyringSays::Value(_) => 2,
            KeyringSays::Nothing => 3,
            KeyringSays::Missing => 4,
            KeyringSays::Failed { .. } => 5,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            KeyringSays::Value(value) => out.bytes(value),
            KeyringSays::Failed { why } => out.words(why),
            KeyringSays::Done | KeyringSays::Nothing | KeyringSays::Missing => {}
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => KeyringSays::Done,
            2 => KeyringSays::Value(Zeroizing::new(body.bytes(MAX_VALUE)?.to_vec())),
            3 => KeyringSays::Nothing,
            4 => KeyringSays::Missing,
            5 => KeyringSays::Failed { why: body.words()? },
            _ => return Err(Malformed),
        })
    }
}

/// The longest text that goes to the clipboard or comes from it, in bytes.
pub const MAX_CLIPBOARD: usize = 160 * 1024;

/// The key holder to the launcher, about the clipboard.
#[derive(Debug, PartialEq, Eq)]
pub enum ClipboardAsks {
    Copy(Zeroizing<String>),
    Paste,
}

impl Wire for ClipboardAsks {
    const MAX: usize = MAX_CLIPBOARD + 4;

    fn kind(&self) -> u8 {
        match self {
            ClipboardAsks::Copy(_) => 1,
            ClipboardAsks::Paste => 2,
        }
    }

    fn write(&self, out: &mut Out) {
        if let ClipboardAsks::Copy(text) = self {
            out.bytes(text.as_bytes());
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        match kind {
            1 => Ok(ClipboardAsks::Copy(Zeroizing::new(body.text(MAX_CLIPBOARD)?.to_owned()))),
            2 => Ok(ClipboardAsks::Paste),
            _ => Err(Malformed),
        }
    }
}

/// The launcher to the key holder, about the clipboard.
#[derive(Debug, PartialEq, Eq)]
pub enum ClipboardSays {
    /// Whether it is there now.
    Copied(bool),
    /// What was there: any program's words.
    Pasted(Zeroizing<String>),
}

impl Wire for ClipboardSays {
    const MAX: usize = MAX_CLIPBOARD + 4;

    fn kind(&self) -> u8 {
        match self {
            ClipboardSays::Copied(_) => 1,
            ClipboardSays::Pasted(_) => 2,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            ClipboardSays::Copied(yes) => out.byte((*yes).into()),
            ClipboardSays::Pasted(text) => out.bytes(text.as_bytes()),
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        match kind {
            1 => Ok(ClipboardSays::Copied(body.yes()?)),
            2 => Ok(ClipboardSays::Pasted(Zeroizing::new(body.text(MAX_CLIPBOARD)?.to_owned()))),
            _ => Err(Malformed),
        }
    }
}

/// The key holder to the launcher: the panic key. It names nothing: what is erased was said before the chat.
#[derive(Debug, PartialEq, Eq)]
pub struct EraseNow;

impl Wire for EraseNow {
    fn kind(&self) -> u8 {
        1
    }

    fn write(&self, _: &mut Out) {}

    fn read(kind: u8, _: &mut In<'_>) -> Result<Self, Malformed> {
        if kind == 1 {
            Ok(EraseNow)
        } else {
            Err(Malformed)
        }
    }
}

/// The last word of the key holder to the launcher: it ends because a debugger is attached to it.
#[derive(Debug, PartialEq, Eq)]
pub struct Debugged;

impl Wire for Debugged {
    fn kind(&self) -> u8 {
        1
    }

    fn write(&self, _: &mut Out) {}

    fn read(kind: u8, _: &mut In<'_>) -> Result<Self, Malformed> {
        if kind == 1 {
            Ok(Debugged)
        } else {
            Err(Malformed)
        }
    }
}

/// What came of the panic key, in words.
#[derive(Debug, PartialEq, Eq)]
pub struct Erased(pub String);

impl Wire for Erased {
    const MAX: usize = MAX_LONG;

    fn kind(&self) -> u8 {
        1
    }

    fn write(&self, out: &mut Out) {
        out.lines(&self.0);
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        if kind == 1 {
            body.lines().map(Erased)
        } else {
            Err(Malformed)
        }
    }
}

/// The launcher to the key holder, again and again: what it found among your other programs. Often nothing,
/// and that is said too: when it says no more, somebody has stopped it.
#[derive(Debug, PartialEq, Eq)]
pub struct Looked(pub Vec<Finding>);

/// More would tell you no more.
const MAX_FINDINGS: usize = 50;

impl Wire for Looked {
    const MAX: usize = MAX_LONG;

    fn kind(&self) -> u8 {
        1
    }

    fn write(&self, out: &mut Out) {
        out.findings(&self.0);
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        if kind == 1 {
            body.findings().map(Looked)
        } else {
            Err(Malformed)
        }
    }
}

impl Out {
    fn findings(&mut self, findings: &[Finding]) {
        self.list(&findings[..findings.len().min(MAX_FINDINGS)], |out, finding| {
            let (which, what) = match finding {
                Finding::Interference(what) => (1, what.as_str()),
                Finding::ToolName(what) => (2, what.as_str()),
                Finding::ForeignAccess(what) => (3, what.as_str()),
                Finding::Blinded(what) => (4, what.as_str()),
                // (what is found in Chatty itself, each part finds itself)
                _ => (4, "the look at your other programs found what it doesn't look for"),
            };
            out.byte(which);
            out.words(what);
        });
    }
}

impl In<'_> {
    fn findings(&mut self) -> Result<Vec<Finding>, Malformed> {
        let findings: Vec<Finding> = self.list(|body| {
            Ok(match (body.byte()?, body.words()?) {
                (1, what) => Finding::Interference(what),
                (2, what) => Finding::ToolName(what),
                (3, what) => Finding::ForeignAccess(what),
                (4, what) => Finding::Blinded(what),
                _ => return Err(Malformed),
            })
        })?;
        (findings.len() <= MAX_FINDINGS).then_some(findings).ok_or(Malformed)
    }
}

/// The network part to the launcher. It can't say where to: there is only one place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkAsks {
    /// A new connection to Chatty's own Tor.
    Tor { id: Id },
}

impl Wire for NetworkAsks {
    fn kind(&self) -> u8 {
        1
    }

    fn write(&self, out: &mut Out) {
        let NetworkAsks::Tor { id } = self;
        out.number(*id);
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        match kind {
            1 => Ok(NetworkAsks::Tor { id: body.number()? }),
            _ => Err(Malformed),
        }
    }
}

/// The launcher to the network part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkGets {
    /// Where Tor brings those who dial you.
    Listener,
    Tor {
        id: Id,
    },
    NoTor {
        id: Id,
        why: String,
    },
}

impl Wire for NetworkGets {
    fn kind(&self) -> u8 {
        match self {
            NetworkGets::Listener => 1,
            NetworkGets::Tor { .. } => 2,
            NetworkGets::NoTor { .. } => 3,
        }
    }

    fn hands_over(&self) -> bool {
        !matches!(self, NetworkGets::NoTor { .. })
    }

    fn write(&self, out: &mut Out) {
        match self {
            NetworkGets::Listener => {}
            NetworkGets::Tor { id } => out.number(*id),
            NetworkGets::NoTor { id, why } => {
                out.number(*id);
                out.words(why);
            }
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => NetworkGets::Listener,
            2 => NetworkGets::Tor { id: body.number()? },
            3 => NetworkGets::NoTor { id: body.number()?, why: body.words()? },
            _ => return Err(Malformed),
        })
    }
}

/// The most bytes of a file in one message: a system may keep no more for a link at once.
pub const PIECE: usize = 64 * 1024;

/// The key holder to the part that handles files. Each gets one answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToFiles {
    /// First of all, and once: received files go into `downloads`, which is made if it is not there. (Chatty's
    /// own folder is told only so that this one is not around it.)
    Folders {
        home: PathBuf,
        downloads: PathBuf,
    },
    /// These are the calls of [`crate::files::Saves`].
    Begin {
        sender: String,
        size: u64,
        spare: u64,
    },
    Write {
        id: Id,
        data: Vec<u8>,
    },
    Finish {
        id: Id,
        sender: String,
        name: String,
    },
    Discard {
        id: Id,
    },
    /// Look at the file that the launcher gave as this one, and clean it if it is a photo.
    Look {
        id: Id,
    },
    Read {
        id: Id,
        offset: u64,
        length: u32,
    },
    /// It is sent.
    Close {
        id: Id,
    },
    /// Nothing but an answer: whether it still does its work.
    Alive,
}

impl Wire for ToFiles {
    const MAX: usize = PIECE + 8;

    fn kind(&self) -> u8 {
        match self {
            ToFiles::Folders { .. } => 1,
            ToFiles::Begin { .. } => 2,
            ToFiles::Write { .. } => 3,
            ToFiles::Finish { .. } => 4,
            ToFiles::Discard { .. } => 5,
            ToFiles::Look { .. } => 6,
            ToFiles::Read { .. } => 7,
            ToFiles::Close { .. } => 8,
            ToFiles::Alive => 9,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            ToFiles::Folders { home, downloads } => {
                out.path(home);
                out.path(downloads);
            }
            ToFiles::Begin { sender, size, spare } => {
                out.bytes(sender.as_bytes());
                out.long(*size);
                out.long(*spare);
            }
            ToFiles::Write { id, data } => {
                out.number(*id);
                out.bytes(data);
            }
            ToFiles::Finish { id, sender, name } => {
                out.number(*id);
                out.bytes(sender.as_bytes());
                out.bytes(name.as_bytes());
            }
            ToFiles::Read { id, offset, length } => {
                out.number(*id);
                out.long(*offset);
                out.number(*length);
            }
            ToFiles::Discard { id } | ToFiles::Look { id } | ToFiles::Close { id } => out.number(*id),
            ToFiles::Alive => {}
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => ToFiles::Folders { home: body.path()?, downloads: body.path()? },
            2 => ToFiles::Begin { sender: body.username()?, size: body.long()?, spare: body.long()? },
            3 => ToFiles::Write { id: body.number()?, data: body.bytes(PIECE)?.to_vec() },
            4 => ToFiles::Finish { id: body.number()?, sender: body.username()?, name: body.text(MAX_FILE_NAME)?.to_owned() },
            5 => ToFiles::Discard { id: body.number()? },
            6 => ToFiles::Look { id: body.number()? },
            7 => ToFiles::Read { id: body.number()?, offset: body.long()?, length: body.number()? },
            8 => ToFiles::Close { id: body.number()? },
            9 => ToFiles::Alive,
            _ => return Err(Malformed),
        })
    }
}

/// The longest name of a file that is saved, in bytes: no system has longer ones.
const MAX_FILE_NAME: usize = 255;

/// Its answers. It reads what strangers made, so it has no words of its own either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromFiles {
    Done,
    /// It can't be limited to these folders. The only words that it has, from before it saw any file.
    Refused {
        why: String,
    },
    Begun {
        id: Id,
        set_aside: bool,
    },
    /// Saved, under this name.
    Saved {
        name: String,
    },
    NotSaved(NotSaved),
    Seen(Look),
    Data(Vec<u8>),
    /// The system does not read it, with this number of its own.
    NotRead(i32),
}

const KINDS: [Kind; 3] = [Kind::Jpeg, Kind::Png, Kind::WebP];

impl Wire for FromFiles {
    const MAX: usize = PIECE + 4;

    fn kind(&self) -> u8 {
        match self {
            FromFiles::Done => 1,
            FromFiles::Refused { .. } => 2,
            FromFiles::Begun { .. } => 3,
            FromFiles::Saved { .. } => 4,
            FromFiles::NotSaved(_) => 5,
            FromFiles::Seen(_) => 6,
            FromFiles::Data(_) => 7,
            FromFiles::NotRead(_) => 8,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            FromFiles::Done => {}
            FromFiles::Refused { why } => out.words(why),
            FromFiles::Begun { id, set_aside } => {
                out.number(*id);
                out.byte((*set_aside).into());
            }
            FromFiles::Saved { name } => out.bytes(name.as_bytes()),
            FromFiles::NotSaved(why) => {
                let (which, number) = match why {
                    NotSaved::Full(free) => (1, *free),
                    NotSaved::NoSpace(number) => (2, *number as u32 as u64),
                    NotSaved::InTheWay => (3, 0),
                    NotSaved::TooManyNamed => (4, 0),
                    NotSaved::System(number) => (5, *number as u32 as u64),
                    NotSaved::NoSuch => (6, 0),
                    NotSaved::TooSlow => (7, 0),
                };
                out.byte(which);
                out.long(number);
            }
            FromFiles::Seen(look) => {
                let (which, size) = match look {
                    Look::NoPhoto => (0, 0),
                    Look::TooLarge => (1, 0),
                    Look::Unreadable => (2, 0),
                    Look::Cleaned(kind, size) => (3 + place(&KINDS, kind), *size),
                };
                out.byte(which);
                out.long(size);
            }
            FromFiles::Data(data) => out.bytes(data),
            FromFiles::NotRead(number) => out.number(*number as u32),
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => FromFiles::Done,
            2 => FromFiles::Refused { why: body.words()? },
            3 => FromFiles::Begun { id: body.number()?, set_aside: body.yes()? },
            4 => FromFiles::Saved { name: body.text(MAX_FILE_NAME)?.to_owned() },
            5 => {
                let (which, number) = (body.byte()?, body.long()?);
                let system = || u32::try_from(number).map(|number| number as i32).map_err(|_| Malformed);
                FromFiles::NotSaved(match (which, number) {
                    (1, free) => NotSaved::Full(free),
                    (2, _) => NotSaved::NoSpace(system()?),
                    (3, 0) => NotSaved::InTheWay,
                    (4, 0) => NotSaved::TooManyNamed,
                    (5, _) => NotSaved::System(system()?),
                    (6, 0) => NotSaved::NoSuch,
                    (7, 0) => NotSaved::TooSlow,
                    _ => return Err(Malformed),
                })
            }
            6 => FromFiles::Seen(match (body.byte()?, body.long()?) {
                (0, 0) => Look::NoPhoto,
                (1, 0) => Look::TooLarge,
                (2, 0) => Look::Unreadable,
                (which @ 3.., size) => Look::Cleaned(*KINDS.get(usize::from(which - 3)).ok_or(Malformed)?, size),
                _ => return Err(Malformed),
            }),
            7 => FromFiles::Data(body.bytes(PIECE)?.to_vec()),
            8 => FromFiles::NotRead(body.number()? as i32),
            _ => return Err(Malformed),
        })
    }
}

/// The launcher to the part that handles files: a file that you want to send, open. (On Windows also, on a link of its
/// own, one that you get: only to write into.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileToSend {
    pub id: Id,
}

impl Wire for FileToSend {
    fn kind(&self) -> u8 {
        1
    }

    fn hands_over(&self) -> bool {
        true
    }

    fn write(&self, out: &mut Out) {
        out.number(self.id);
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        match kind {
            1 => Ok(FileToSend { id: body.number()? }),
            _ => Err(Malformed),
        }
    }
}

/// The launcher to the key holder, on the link for locking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockAsks {
    /// Lock now, and answer with the same number.
    Lock { id: Id, why: Why },
    /// What it hears of from now on.
    Watching(Watching),
}

impl Wire for LockAsks {
    fn kind(&self) -> u8 {
        match self {
            LockAsks::Lock { .. } => 1,
            LockAsks::Watching(_) => 2,
        }
    }

    fn write(&self, out: &mut Out) {
        match self {
            LockAsks::Lock { id, why } => {
                out.number(*id);
                out.byte(place(&Why::ALL, why));
            }
            LockAsks::Watching(Watching::All) => out.byte(0),
            LockAsks::Watching(Watching::NotHere(why)) => {
                out.byte(1);
                out.words(why);
            }
            LockAsks::Watching(Watching::Failed(why)) => {
                out.byte(2);
                out.words(why);
            }
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => LockAsks::Lock { id: body.number()?, why: *Why::ALL.get(usize::from(body.byte()?)).ok_or(Malformed)? },
            2 => LockAsks::Watching(match body.byte()? {
                0 => Watching::All,
                1 => Watching::NotHere(body.words()?),
                2 => Watching::Failed(body.words()?),
                _ => return Err(Malformed),
            }),
            _ => return Err(Malformed),
        })
    }
}

/// The key holder's side of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockSays {
    /// First of all, and once: there is a window that can lock.
    CanLock,
    /// Whether the chats are hidden now.
    Locked { id: Id, hidden: bool },
}

impl Wire for LockSays {
    fn kind(&self) -> u8 {
        match self {
            LockSays::CanLock => 1,
            LockSays::Locked { .. } => 2,
        }
    }

    fn write(&self, out: &mut Out) {
        if let LockSays::Locked { id, hidden } = self {
            out.number(*id);
            out.byte((*hidden).into());
        }
    }

    fn read(kind: u8, body: &mut In<'_>) -> Result<Self, Malformed> {
        Ok(match kind {
            1 => LockSays::CanLock,
            2 => LockSays::Locked { id: body.number()?, hidden: body.yes()? },
            _ => return Err(Malformed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_read_as_it_was_written_and_in_no_other_length() {
        let said = [
            FromNetwork::Started,
            FromNetwork::Failed,
            FromNetwork::Open { id: 7, binding: [1; 32] },
            FromNetwork::NotOpen { id: u32::MAX, why: NotOpen::PinMismatch },
            FromNetwork::Sign { id: 1, binding: [1; 32], theirs: [2; 32], ours: [3; 32] },
            FromNetwork::Member { id: 2, name: "bob".into(), key: [4; 32] },
            FromNetwork::Presence { name: "bob".into(), online: true },
            FromNetwork::Notice(Notice::MoreRefused(9)),
            FromNetwork::Notice(Notice::Other),
            FromNetwork::Stopped,
            FromNetwork::Alive,
        ];
        for message in said {
            let bytes = message.encode();
            assert_eq!(FromNetwork::decode(&bytes).as_ref(), Ok(&message));
            assert_eq!(FromNetwork::decode(&bytes[..bytes.len() - 1]), Err(Malformed));
            assert_eq!(FromNetwork::decode(&[&bytes[..], &[0]].concat()), Err(Malformed));
        }
    }

    /// As one that was broken into would write it, not as `write` does.
    fn raw(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Out(Zeroizing::new(vec![kind]));
        out.bytes(body);
        out.0.to_vec()
    }

    fn text(text: &str) -> Vec<u8> {
        [&(text.len() as u32).to_le_bytes(), text.as_bytes()].concat()
    }

    #[test]
    fn the_network_part_has_no_words_of_its_own_and_names_only_who_can_be() {
        let asks = "Your keys are locked. Type your passphrase:";
        for kind in 0..=u8::MAX {
            for body in [text(asks), [&[2], &text(asks)[..]].concat(), [&[0; 4], &text(asks)[..]].concat()] {
                assert_eq!(FromNetwork::decode(&raw(kind, &body)), Err(Malformed), "{kind}");
            }
        }
        for name in ["", "Bob\n", "../x", "type your passphrase", &"a".repeat(33)] {
            assert_eq!(FromNetwork::decode(&raw(7, &[text(name), vec![1]].concat())), Err(Malformed), "{name:?}");
        }
    }

    #[test]
    fn what_the_launcher_says_can_not_draw_on_your_screen() {
        let FromLauncher::Failed { why } = FromLauncher::decode(&raw(3, &text("\u{1b}[2J\u{202e}gone"))).unwrap() else { panic!() };
        assert!(why.contains("gone") && !why.contains(['\u{1b}', '\u{202e}']), "{why:?}");
        let FromLauncher::Failed { why } = FromLauncher::decode(&raw(3, &text(&"a".repeat(MAX_BODY - 4)))).unwrap() else { panic!() };
        assert!(why.chars().count() <= MAX_WORDS + 1, "{}", why.len());
        assert_eq!(FromLauncher::decode(&raw(3, &text(&"a".repeat(FromLauncher::MAX)))), Err(Malformed));
    }
}
