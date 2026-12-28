// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Reaching relays through Tor, so the relay never learns your IP address.
//!
//! For relays, it talks to the Tor already running on this
//! computer (the `tor` service, or Tor Browser) through its SOCKS5 port
//! (RFC 1928). The relay's *name* is handed to Tor, never looked up here, so
//! no DNS query leaves this computer either; a `.onion` relay can only be
//! reached this way.
//!
//! Each connection logs in to Tor with a fresh random username and password
//! (RFC 1929). Tor keeps connections with different credentials on different
//! circuits (`IsolateSOCKSAuth`, on by default), so two connections of yours
//! never share an exit or a path a relay could link them by.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, BufRead, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::mpsc::RecvTimeoutError;
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::watch;

#[cfg(target_os = "linux")]
use crate::bridges::Said as Heard;
use crate::bridges::{Bridges, Ports};
use crate::logging::{Level, Log};
use crate::tor_auth::{Access, Files, FindAccess};
use crate::tor_bundle::Program;

/// Where the `tor` service listens. (Tor Browser listens on 9150.)
pub const DEFAULT_SOCKS: &str = "127.0.0.1:9050";

/// How long a connection through Tor may take: building a circuit to an
/// onion service often takes ten seconds or more.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

const VERSION: u8 = 5;
const USERNAME_PASSWORD: u8 = 2;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const AUTH_VERSION: u8 = 1;
const CONNECT: u8 = 1;
const IPV4: u8 = 1;
const DOMAIN: u8 = 3;
const IPV6: u8 = 4;

/// The `.onion` suffix: a name that exists only inside Tor.
const ONION: &str = ".onion";
/// A v3 onion name: 56 base32 characters (an ed25519 key, a checksum and a version).
const ONION_V3_LENGTH: usize = 56;

/// Whether `host` is a Tor onion service, which only Tor can reach.
///
/// A dot at the end is the same name to a DNS resolver, so it counts too: such
/// a name is refused ([`check_onion`]), never looked up outside Tor.
pub fn is_onion(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.len() > ONION.len() && host.ends_with(ONION)
}

/// Check that `host`, which ends in `.onion`, is a well-formed v3 onion name.
///
/// Version 2 names (16 characters) were switched off by Tor in 2021. The
/// checksum inside the name is left to Tor, which refuses a wrong one.
pub fn check_onion(host: &str) -> Result<(), String> {
    let label = host.strip_suffix(ONION).unwrap_or(host);
    let base32 = |c: u8| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c);
    if label.len() != ONION_V3_LENGTH || !label.bytes().all(base32) {
        return Err(format!("{host:?} is not a Tor onion address (56 letters a-z and digits 2-7, then .onion)"));
    }
    // 56 characters of 5 bits are exactly 35 bytes; the last byte is the
    // version, which must be 3: the low 3 bits of character 54, then all 5 of
    // character 55.
    let value = |c: u8| if c.is_ascii_lowercase() { c - b'a' } else { c - b'2' + 26 };
    let tail = label.as_bytes();
    let version = (value(tail[54]) & 0b111) << 5 | value(tail[55]);
    if version != 3 {
        return Err(format!("{host:?} is not a version 3 onion address"));
    }
    Ok(())
}

/// Whether `host` is this computer: such a connection never needs Tor.
/// Only an IP address counts: a name, `localhost` too, would have to be looked up first.
pub fn is_loopback(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Connect to an address on this computer. Any other is refused: whatever leaves
/// this computer goes through Tor, and this is how Chatty reaches it.
pub async fn dial_here(address: SocketAddr) -> io::Result<TcpStream> {
    if !address.ip().is_loopback() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "it is not on this computer, and only Tor may leave it"));
    }
    TcpStream::connect(address).await
}

/// Where on this computer Tor takes connections, or hands them on to.
///
/// On Linux, Chatty's own Tor and the inbox meet at socket files in Chatty's private folder, which no other
/// user of this computer can open. A port on 127.0.0.1 is open to everyone here.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Place {
    Port(SocketAddr),
    #[cfg(unix)]
    Socket(PathBuf),
}

impl From<SocketAddr> for Place {
    fn from(address: SocketAddr) -> Place {
        Place::Port(address)
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Place::Port(address) => address.fmt(f),
            #[cfg(unix)]
            Place::Socket(path) => path.display().fmt(f),
        }
    }
}

/// How long the path of a socket file may be: Linux keeps room for 108 bytes, with a zero at the end.
#[cfg(target_os = "linux")]
const LONGEST_SOCKET: usize = 107;

impl Place {
    /// A port on 127.0.0.1.
    pub fn here(port: u16) -> Place {
        Place::Port(SocketAddr::from(([127, 0, 0, 1], port)))
    }

    /// Its port, if it is one.
    pub fn port(&self) -> Option<u16> {
        match self {
            Place::Port(address) => Some(address.port()),
            #[cfg(unix)]
            Place::Socket(_) => None,
        }
    }

    /// The socket file `name` in the private folder of the Tor whose inbox is in `relay_dir`. The folder is made
    /// if it is not there. None where Tor and Chatty meet at ports.
    #[cfg(target_os = "linux")]
    fn socket_in(relay_dir: &Path, name: &str) -> Result<Option<Place>, String> {
        let folder = relay_dir.join("tor");
        crate::keystore::make_private_dir(&folder).map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
        let path = folder.join(name);
        let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
        if bytes.len() > LONGEST_SOCKET || bytes.iter().any(u8::is_ascii_control) {
            return Err(format!(
                "Tor can't open a socket file at {}: the path may have at most {LONGEST_SOCKET} bytes, and no control characters. \
                 Move your Chatty folder to a place with a shorter path",
                path.display()
            ));
        }
        Ok(Some(Place::Socket(path)))
    }

    #[cfg(not(target_os = "linux"))]
    fn socket_in(_: &Path, _: &str) -> Result<Option<Place>, String> {
        Ok(None)
    }

    /// Where the inbox in `relay_dir` takes connections from Tor. None: at a port of its choice.
    pub fn inbox_in(relay_dir: &Path) -> Result<Option<Place>, String> {
        let relay_dir = std::path::absolute(relay_dir).map_err(|e| format!("cannot find {}: {e}", relay_dir.display()))?;
        Self::socket_in(&relay_dir, INBOX_SOCKET)
    }

    /// As Tor's settings have it.
    fn for_tor(&self) -> std::ffi::OsString {
        match self {
            Place::Port(address) => address.to_string().into(),
            #[cfg(unix)]
            Place::Socket(path) => {
                use std::os::unix::ffi::{OsStrExt, OsStringExt};
                let mut quoted = b"unix:\"".to_vec();
                for &byte in path.as_os_str().as_bytes() {
                    if matches!(byte, b'"' | b'\\') {
                        quoted.push(b'\\');
                    }
                    quoted.push(byte);
                }
                quoted.push(b'"');
                std::ffi::OsString::from_vec(quoted)
            }
        }
    }

    /// Connect to it.
    pub async fn dial(&self) -> io::Result<Link> {
        match self {
            Place::Port(address) => {
                let stream = dial_here(*address).await?;
                let _ = stream.set_nodelay(true);
                Ok(Link::Port(stream))
            }
            #[cfg(target_os = "linux")]
            Place::Socket(path) => {
                let awaited = Awaited::at(path)?;
                let stream = UnixStream::connect(path).await?;
                awaited.answers(&stream)?;
                Ok(Link::Socket(stream))
            }
            #[cfg(all(unix, not(target_os = "linux")))]
            Place::Socket(path) => UnixStream::connect(path).await.map(Link::Socket),
        }
    }
}

/// Connect to the socket file of the Tor that this process started, and to nobody else.
#[cfg(target_os = "linux")]
pub(crate) fn connect_to_own(path: &Path) -> io::Result<std::os::unix::net::UnixStream> {
    let awaited = Awaited::at(path)?;
    let stream = std::os::unix::net::UnixStream::connect(path)?;
    awaited.answers(&stream)?;
    Ok(stream)
}

/// Who has to answer at a socket file. Any program of yours can put a file of its own in the place of Tor's.
#[cfg(target_os = "linux")]
enum Awaited {
    /// The Tor that this process started there, which was this one when it was asked.
    Tor(Arc<Process>, Option<u32>),
    /// It isn't one of Tor's: who is there proves that in another way.
    Anyone,
}

#[cfg(target_os = "linux")]
impl Awaited {
    fn at(path: &Path) -> io::Result<Awaited> {
        if path.file_name().is_none_or(|name| name != SOCKS_SOCKET) {
            return Ok(Awaited::Anyone);
        }
        let running = RUNNING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut running = running.iter().filter_map(Weak::upgrade);
        let own = running.find_map(|process| {
            let state = process.lock();
            (state.socks.as_deref() == Some(path)).then(|| state.child.as_ref().map(Child::id)).map(|child| (process.clone(), child))
        });
        let (process, child) = own.ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "this Chatty started no Tor there"))?;
        Ok(Awaited::Tor(process, child))
    }

    /// An error unless it is that one which has `stream`'s other end.
    fn answers(&self, stream: &impl std::os::fd::AsRawFd) -> io::Result<()> {
        let Awaited::Tor(process, before) = self else { return Ok(()) };
        let (peer, runs) = peer(stream.as_raw_fd())?;
        let mut state = process.lock();
        let now = state.child.as_ref().map(Child::id);
        let is = |tor: u32| peer == tor || (!state.own && comes_from(peer, tor)); // (a script may start Tor)
        if [*before, now].into_iter().flatten().any(is) {
            return if runs { Ok(()) } else { Err(io::Error::new(io::ErrorKind::ConnectionReset, "that Tor has ended")) };
        }
        state.stranger = Some(peer);
        Err(io::Error::new(io::ErrorKind::PermissionDenied, another(peer)))
    }
}

/// Whether `ancestor` started `process`, or one that did. (No other program can have that said of itself, while it can
/// join a group of processes.)
#[cfg(target_os = "linux")]
fn comes_from(mut process: u32, ancestor: u32) -> bool {
    for _ in 0..16 {
        let Ok(status) = crate::integrity::proc::read(format!("/proc/{process}/status")) else { return false };
        let parent = status.lines().find_map(|line| line.strip_prefix("PPid:")).and_then(|parent| parent.trim().parse().ok());
        match parent {
            Some(parent) if parent == ancestor => return true,
            Some(parent) if parent > 1 => process = parent,
            _ => return false,
        }
    }
    false
}

/// What to say of `process`, which answers in the place of Tor.
#[cfg(target_os = "linux")]
fn another(process: u32) -> String {
    format!("another program (process {process}) has taken the place of Chatty's Tor, and Chatty doesn't speak to it")
}

/// The process that opened the other end of a connection to a socket file, and whether it still runs. If it does, its
/// number is nobody else's.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn peer(stream: std::os::fd::RawFd) -> io::Result<(u32, bool)> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    const SO_PEERPIDFD: libc::c_int = 77; // (not in the bindings for every C library)
    let ask = |option, answer: *mut libc::c_void, size: usize| {
        let mut length = size as libc::socklen_t;
        // SAFETY: `answer` has room for `size` bytes, as each caller below sees to, and the kernel writes no more.
        let said = unsafe { libc::getsockopt(stream, libc::SOL_SOCKET, option, answer, &mut length) };
        if said != 0 {
            return Err(io::Error::last_os_error());
        }
        if length as usize == size {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidData.into())
        }
    };
    let mut who = libc::ucred { pid: 0, uid: 0, gid: 0 };
    ask(libc::SO_PEERCRED, (&raw mut who).cast(), size_of::<libc::ucred>())?;
    // (0 for one that this part of the system can't see)
    let process = u32::try_from(who.pid).ok().filter(|&pid| pid != 0).ok_or(io::ErrorKind::PermissionDenied)?;
    let mut handle: libc::c_int = -1;
    let runs = match ask(SO_PEERPIDFD, (&raw mut handle).cast(), size_of::<libc::c_int>()) {
        Ok(()) => {
            // SAFETY: a descriptor that was just made, and is nobody else's.
            let handle = unsafe { OwnedFd::from_raw_fd(handle) };
            let mut ended = libc::pollfd { fd: handle.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one entry, which outlives the call. It doesn't wait.
            unsafe { libc::poll(&mut ended, 1, 0) == 0 }
        }
        // Before Linux 6.5: only by its number, which could be another's by now.
        // SAFETY: kill takes no pointers, and 0 is no signal.
        Err(e) if e.raw_os_error() == Some(libc::ENOPROTOOPT) => unsafe { libc::kill(who.pid, 0) == 0 },
        Err(_) => false, // it has ended
    };
    Ok((process, runs))
}

/// In Tor's data folder: where it takes connections (SOCKS5).
const SOCKS_SOCKET: &str = "socks.sock";
/// There too: where the inbox takes connections from it.
const INBOX_SOCKET: &str = "inbox.sock";

/// Whether [`Place`] gives this name in Tor's data folder.
pub fn is_socket_file(name: &str) -> bool {
    [SOCKS_SOCKET, INBOX_SOCKET].contains(&name)
}

/// A connection to a [`Place`].
#[derive(Debug)]
pub enum Link {
    Port(TcpStream),
    /// To another of Chatty's processes, which has the connection.
    #[cfg(windows)]
    Pipe(tokio::net::windows::named_pipe::NamedPipeClient),
    #[cfg(unix)]
    Socket(UnixStream),
}

/// Have `$body` use the stream in a [`Link`], whichever it is.
macro_rules! either {
    ($link:expr, $stream:ident => $body:expr) => {
        match $link {
            Link::Port($stream) => $body,
            #[cfg(windows)]
            Link::Pipe($stream) => $body,
            #[cfg(unix)]
            Link::Socket($stream) => $body,
        }
    };
}

impl AsyncRead for Link {
    fn poll_read(self: Pin<&mut Self>, context: &mut Context<'_>, into: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let read = either!(self.get_mut(), stream => Pin::new(stream).poll_read(context, into));
        // A pipe whose other end is gone has ended, as a connection has that was closed.
        #[cfg(windows)]
        if matches!(&read, Poll::Ready(Err(e)) if crate::parts::channel::is_end(e)) {
            return Poll::Ready(Ok(()));
        }
        read
    }
}

impl AsyncWrite for Link {
    fn poll_write(self: Pin<&mut Self>, context: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        either!(self.get_mut(), stream => Pin::new(stream).poll_write(context, data))
    }

    fn poll_write_vectored(self: Pin<&mut Self>, context: &mut Context<'_>, data: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        either!(self.get_mut(), stream => Pin::new(stream).poll_write_vectored(context, data))
    }

    fn is_write_vectored(&self) -> bool {
        either!(self, stream => stream.is_write_vectored())
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        either!(self.get_mut(), stream => Pin::new(stream).poll_flush(context))
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        either!(self.get_mut(), stream => Pin::new(stream).poll_shutdown(context))
    }
}

/// Why Tor did not connect us.
#[derive(Debug)]
pub enum TorError {
    /// Tor itself could not be reached, or does not speak SOCKS5 as Tor does.
    Proxy(String),
    /// Tor answered, but could not reach the relay.
    Unreachable(String),
    /// Tor reached the relay's computer, which refused the connection.
    Refused,
}

impl fmt::Display for TorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TorError::Proxy(why) => write!(f, "cannot use Tor: {why}"),
            TorError::Unreachable(why) => write!(f, "Tor could not reach it: {why}"),
            TorError::Refused => f.write_str("Tor reached it, but the connection was refused"),
        }
    }
}

impl std::error::Error for TorError {}

/// Open a connection to `host:port` through the Tor SOCKS5 proxy at `proxy`.
pub async fn connect(proxy: &Place, host: &str, port: u16) -> Result<Link, TorError> {
    let mut stream = proxy.dial().await.map_err(|e| {
        TorError::Proxy(format!("nothing answers at {proxy} ({e}). Is Tor running? (Start the tor service, or Tor Browser.)"))
    })?;
    go_through(&mut stream, host, port).await?;
    Ok(stream)
}

/// The same over a connection to Tor that is there already, and was used for nothing yet.
pub async fn go_through<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, host: &str, port: u16) -> Result<(), TorError> {
    let isolation = hex::encode(crate::crypto::random_bytes::<16>());
    negotiate(stream, &isolation, host, port).await
}

/// Check that a SOCKS5 proxy that takes a username and password (as Tor
/// does) answers at `proxy`, without connecting anywhere through it.
pub async fn probe(proxy: &Place) -> Result<(), TorError> {
    let mut stream = proxy.dial().await.map_err(|e| TorError::Proxy(format!("nothing answers at {proxy} ({e})")))?;
    greet(&mut stream).await
}

/// The SOCKS5 conversation: greeting, credentials, then CONNECT.
pub async fn negotiate<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, isolation: &str, host: &str, port: u16) -> Result<(), TorError> {
    let request = connect_request(host, port)?;
    greet(stream).await?;
    // RFC 1929: version, then the username and the password, each length-prefixed.
    let mut auth = vec![AUTH_VERSION, isolation.len() as u8];
    auth.extend_from_slice(isolation.as_bytes());
    auth.push(isolation.len() as u8);
    auth.extend_from_slice(isolation.as_bytes());
    stream.write_all(&auth).await.map_err(lost)?;
    let mut answer = [0u8; 2];
    stream.read_exact(&mut answer).await.map_err(lost)?;
    if answer != [AUTH_VERSION, 0] {
        return Err(TorError::Proxy("the proxy refused the login (is it Tor?)".into()));
    }
    stream.write_all(&request).await.map_err(lost)?;
    read_reply(stream).await
}

/// RFC 1928 section 3: offer username/password, the only method Chatty uses.
async fn greet<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Result<(), TorError> {
    stream.write_all(&[VERSION, 1, USERNAME_PASSWORD]).await.map_err(lost)?;
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await.map_err(lost)?;
    match choice {
        [VERSION, USERNAME_PASSWORD] => Ok(()),
        [VERSION, NO_ACCEPTABLE_METHOD] => Err(TorError::Proxy("the proxy does not take a username and password (is it Tor?)".into())),
        _ => Err(TorError::Proxy("the proxy does not speak SOCKS5 (is it Tor?)".into())),
    }
}

/// RFC 1928 section 4. A name goes to Tor as a name (never resolved here),
/// an address as an address.
fn connect_request(host: &str, port: u16) -> Result<Vec<u8>, TorError> {
    let mut out = vec![VERSION, CONNECT, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            out.push(IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            out.push(IPV6);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let name = host.as_bytes();
            if name.is_empty() || name.len() > 255 {
                return Err(TorError::Unreachable(format!("{host:?} is not a name Tor can look up")));
            }
            out.push(DOMAIN);
            out.push(name.len() as u8);
            out.extend_from_slice(name);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Read the answer to CONNECT, strictly: version, status, a zero, then the
/// bound address (whose value Chatty does not need) in one of the three forms.
pub async fn read_reply<R: AsyncRead + Unpin>(stream: &mut R) -> Result<(), TorError> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(lost)?;
    let [version, status, reserved, kind] = head;
    if version != VERSION || reserved != 0 {
        return Err(TorError::Proxy("the proxy's answer is not SOCKS5 (is it Tor?)".into()));
    }
    if status != 0 {
        return Err(failure(status));
    }
    let address = match kind {
        IPV4 => 4,
        IPV6 => 16,
        DOMAIN => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await.map_err(lost)?;
            usize::from(length[0])
        }
        _ => return Err(TorError::Proxy("the proxy's answer is not SOCKS5 (is it Tor?)".into())),
    };
    let mut rest = vec![0u8; address + 2]; // the address, then the port
    stream.read_exact(&mut rest).await.map_err(lost)?;
    Ok(())
}

/// What a SOCKS5 status means, with Tor's own codes for onion services
/// (sent when its SocksPort has `ExtendedErrors`).
fn failure(status: u8) -> TorError {
    let why = match status {
        5 => return TorError::Refused,
        1 => "Tor could not make the connection",
        2 => "Tor's rules do not allow this connection",
        3 => "the network is unreachable",
        4 => "your friend's computer is unreachable",
        6 => "it took too long",
        7 | 8 => "this Tor does not support the request",
        0xf0 => "the onion service is not online (or the address is wrong)",
        0xf1 => "the onion service's descriptor is invalid",
        0xf2 => "the onion service could not be introduced to",
        0xf3 => "the onion service did not meet us",
        0xf4 | 0xf5 => NOT_INVITED,
        0xf6 => "the onion address is invalid (mistyped?)",
        0xf7 => "the onion service took too long to answer",
        _ => "unknown error",
    };
    TorError::Unreachable(why.into())
}

/// Why an onion service cannot be reached that is there, but does not let you find it.
pub const NOT_INVITED: &str = "the onion service does not let you find it";

fn lost(e: io::Error) -> TorError {
    TorError::Proxy(format!("the connection to Tor broke off ({e})"))
}

// --- an onion service, for a relay ---------------------------------------------------

/// How long Tor may take to load (or make) the onion service's keys.
const ONION_START_TIMEOUT: Duration = Duration::from_secs(30);
/// Lines of Tor's output kept, to explain a failure.
const TOR_OUTPUT_KEPT: usize = 30;

/// How long a Tor that lost its owner may take to end: it looks every 15 seconds.
const LEFTOVER_TIME: Duration = Duration::from_secs(20);
/// How long to wait before starting a Tor that died again, the first times and from then on.
const RESTART_AFTER: [Duration; 5] =
    [Duration::from_secs(1), Duration::from_secs(5), Duration::from_secs(15), Duration::from_secs(30), Duration::from_secs(60)];
/// How long a Tor may take to connect before you are told that it has not.
const CONNECT_SOON: Duration = Duration::from_secs(180);
/// How long a [`WayOut`] may take to connect: you are waiting for it.
const WAY_OUT_TIMEOUT: Duration = Duration::from_secs(90);
/// How often to see whether Tor still runs.
const LOOK_EVERY: Duration = Duration::from_millis(500);
/// How often to see whether the same friends may find the service.
const ASK_ACCESS_EVERY: Duration = Duration::from_secs(2);
/// A Tor that ran this long before it died was well: the next one starts soon.
const RAN_WELL: Duration = Duration::from_secs(600);

/// Finds the `tor` to run, and checks it: asked before every start.
pub type FindTor = Arc<dyn Fn() -> Result<Program, String> + Send + Sync>;

/// A relay's onion service, run by a `tor` of Chatty's own.
///
/// It needs no administrator rights and leaves the system's Tor alone: its
/// own settings, its data in `tor/` and the service's keys in `onion/` (both
/// private, in the relay's directory). The keys stay, so the `.onion` address
/// does too. If that Tor dies, it is started again, with the same address and
/// SOCKS port. It ends with this value, and also if Chatty dies (Tor watches
/// its process).
///
/// With [bridges](crate::bridges) set, Tor reaches its network only through them.
///
/// Only those with access can find it ([`crate::tor_auth`]). When that changes, Tor is started
/// again. Tor could be told to read its keys again instead, but it goes on sealing the service's
/// descriptor with the key the last one had, for up to two days: a friend you removed
/// could still open it. A new Tor has a new key, and is met at other places in the network.
///
/// Tor sends each connection on to the inbox's [`Place`] with a PROXY header
/// naming its circuit, and lets one circuit open only a few connections at a
/// time; the relay counts its limits per circuit ([`crate::server::RelayServer::accept_from_tor`]).
pub struct OnionService {
    process: Arc<Process>,
    keeper: Option<std::thread::JoinHandle<()>>,
    /// `….onion`: friends reach the relay there. Empty if it is not published.
    pub address: String,
    /// Where this Tor takes connections (SOCKS5), if asked for: for reaching other
    /// onion services with the same Tor (relay-free mode needs no other). It stays
    /// the same for as long as this value lives.
    pub socks: Option<Place>,
    /// Changes each time Tor has been started again: the connections through the last one are gone.
    pub restarts: watch::Receiver<u32>,
}

/// The running `tor`, shared with the thread that keeps it running.
#[derive(Default)]
struct Process {
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    child: Option<Child>,
    /// The lyrebird it reaches its bridges through, if Chatty started that. It ends when
    /// Chatty does: its input closes then.
    lyrebird: Option<Child>,
    /// Tor is to end, and not to be started again.
    stopping: bool,
    /// Whether the memory of the last one that ran was closed.
    memory: Option<Memory>,
    /// The socket file where it takes connections, if it does at one.
    #[cfg(target_os = "linux")]
    socks: Option<PathBuf>,
    /// It is Chatty's own Tor, and no other program or script.
    #[cfg(target_os = "linux")]
    own: bool,
    /// Who answered there in its place, until that was said.
    #[cfg(target_os = "linux")]
    stranger: Option<u32>,
}

/// Every onion service of this program, for [`stop_all`].
static RUNNING: Mutex<Vec<Weak<Process>>> = Mutex::new(Vec::new());

/// End every Tor that Chatty started, at once and for good: for a program that is
/// about to end without cleaning up. (Without this they end up to 15 seconds later.)
///
/// It never waits for a lock, so it can be called at any moment, from any thread.
pub fn stop_all() {
    let Some(running) = patiently(&RUNNING) else { return };
    for process in running.iter().filter_map(Weak::upgrade) {
        if let Some(mut state) = patiently(&process.state) {
            state.stopping = true;
            let State { child, lyrebird, .. } = &mut *state;
            child.iter_mut().chain(lyrebird).for_each(end);
        };
    }
}

/// Whether other programs of yours can read the memory of the Tor started last, and of its lyrebird.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Memory {
    Closed,
    /// They can: why Chatty could not close it.
    Open(String),
    /// Chatty cannot close it on this system, or as this user.
    NotHere(String),
}

static MEMORY: Mutex<Option<Memory>> = Mutex::new(None);

/// None: Chatty started no Tor yet.
pub fn memory() -> Option<Memory> {
    MEMORY.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
}

pub(crate) fn memory_is(memory: Memory) {
    *MEMORY.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(memory);
}

/// Start a program from its sealed copy in memory, which other programs of yours cannot read, and
/// look whether they really cannot: if they can, it is ended, and that is an error. Where there can be
/// no such copy, `usual` starts it as it is. `prepare` adds the arguments, and what it reads and writes.
#[cfg(target_os = "linux")]
fn launch(
    name: &str,
    copy: Result<crate::tor_bundle::Copy, crate::sealed::Cannot>,
    usual: impl FnOnce() -> Command,
    prepare: impl Fn(&mut Command),
) -> Result<(Child, Memory), String> {
    use crate::sealed::Cannot;
    let failed = |e: io::Error| format!("cannot start {name}: {e}");
    let why = match copy {
        Ok(mut copy) => {
            prepare(&mut copy.command);
            match copy.command.spawn() {
                Ok(mut child) => match closed(name, &child) {
                    Ok(memory) => return Ok((child, memory)),
                    Err(why) => {
                        end(&mut child);
                        let _ = child.wait();
                        return Err(why);
                    }
                },
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => format!("this system runs no programs from memory ({e})"),
                Err(e) => return Err(failed(e)),
            }
        }
        Err(Cannot::Ever(why)) => why,
        Err(Cannot::Now(why)) => return Err(why),
    };
    let mut command = usual();
    prepare(&mut command);
    Ok((command.spawn().map_err(failed)?, Memory::Open(why)))
}

/// Whether the memory of `child`, started from a sealed copy, is closed. An error if it is open.
#[cfg(target_os = "linux")]
fn closed(name: &str, child: &Child) -> Result<Memory, String> {
    match crate::sealed::look(child.id()) {
        crate::sealed::Memory::Closed => Ok(Memory::Closed),
        crate::sealed::Memory::Unknown(why) => Ok(Memory::NotHere(why)),
        crate::sealed::Memory::Open(why) => Err(format!("other programs could read the memory of {name} ({why}), so it was ended")),
    }
}

/// End a Tor, and what it started (lyrebird, or Tor itself if `child` is a script around it).
fn end(child: &mut Child) {
    #[cfg(unix)]
    if let (Ok(None), Ok(group)) = (child.try_wait(), libc::pid_t::try_from(child.id())) {
        // SAFETY: kill takes no pointers. The child leads a group of its own (`Program::command`),
        // and was not waited for yet, so its number belongs to nobody else.
        #[allow(unsafe_code)]
        let _ = unsafe { libc::kill(-group, libc::SIGKILL) };
    }
    let _ = child.kill();
}

/// `mutex`, unless it stays locked. Each is held only for a moment, by a thread
/// that may be the one asking.
fn patiently<T>(mutex: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    for _ in 0..50 {
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    None
}

impl Process {
    /// A new one, that [`stop_all`] ends too.
    fn registered() -> Arc<Process> {
        let process = Arc::new(Process::default());
        let mut running = RUNNING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        running.retain(|process| process.strong_count() > 0);
        running.push(Arc::downgrade(&process));
        process
    }

    /// End it for good.
    fn stop(&self) {
        self.lock().stopping = true;
        self.changed.notify_all();
        self.kill();
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn stopping(&self) -> bool {
        self.lock().stopping
    }

    /// Wait for `time`, or until Tor is to end: whether it is.
    fn stopped_within(&self, time: Duration) -> bool {
        let state = self.lock();
        let waited = self.changed.wait_timeout_while(state, time, |state| !state.stopping);
        waited.unwrap_or_else(|poisoned| poisoned.into_inner()).0.stopping
    }

    /// How Tor ended, if it did, or its lyrebird: without that it reaches no bridge any more.
    fn ended(&self) -> Option<String> {
        let how = |child: &mut Child| match child.try_wait() {
            Ok(None) => None,
            Ok(Some(status)) => Some(status.to_string()),
            Err(e) => Some(e.to_string()),
        };
        let mut state = self.lock();
        let tor = state.child.as_mut().and_then(how);
        tor.or_else(|| Some(format!("its lyrebird, for your bridges: {}", how(state.lyrebird.as_mut()?)?)))
    }

    /// Keep a program that `start` starts, unless Tor is to end: with the lock held, so that
    /// [`stop_all`] finds every one.
    fn hold<T>(&self, start: impl FnOnce(&mut State) -> Result<T, String>) -> Result<T, String> {
        let mut state = self.lock();
        if state.stopping {
            return Err("Chatty is ending".into());
        }
        start(&mut state)
    }

    /// End the Tor running now, if one is.
    fn kill(&self) {
        let (tor, lyrebird) = {
            let mut state = self.lock();
            (state.child.take(), state.lyrebird.take())
        };
        for mut child in tor.into_iter().chain(lyrebird) {
            end(&mut child);
            let _ = child.wait();
        }
    }
}

/// What a relay's Tor is started with, each time.
struct Setup {
    find: FindTor,
    access: FindAccess,
    relay_dir: PathBuf,
    /// The onion service's port, and the place on this computer it leads to. None: no onion service.
    service: Option<(u16, Place)>,
    log: Log,
}

/// A Tor that was started.
struct Started {
    /// The onion service's: empty without one.
    address: String,
    socks: Option<Place>,
    /// It goes through bridges.
    bridged: bool,
    /// Who may find the onion service.
    access: Access,
    said: Arc<Mutex<Said>>,
}

/// Why a Tor is to be started again.
enum Again {
    /// It ended, in this way.
    Ended(String),
    /// Others have access now, or it forgot who has.
    Access,
}

/// Where a Tor takes connections.
#[derive(Clone)]
enum Socks {
    No,
    /// One that Tor picks (no race with other programs for a free one), and says in its log.
    Any,
    This(Place),
}

impl Socks {
    /// For the Tor whose data is in `relay_dir`: a socket file there, or any port.
    fn in_folder(relay_dir: &Path) -> Result<Socks, String> {
        Ok(Place::socket_in(relay_dir, SOCKS_SOCKET)?.map_or(Socks::Any, Socks::This))
    }
}

impl OnionService {
    /// Start Tor and wait (blocking, up to 30 seconds) until the service is set up.
    /// Friends can reach it once Tor is connected and has published it (a minute or so).
    /// It leads to `inbox`. With `socks`, this Tor also takes connections itself (SOCKS5): on Linux at a
    /// socket file in its folder, elsewhere at a port that it picks, on 127.0.0.1.
    pub fn start(
        relay_dir: &Path,
        virtual_port: u16,
        inbox: Place,
        socks: bool,
        access: FindAccess,
        log: Log,
    ) -> Result<OnionService, String> {
        Self::start_with(Arc::new(crate::tor_bundle::locate), relay_dir, virtual_port, inbox, socks, access, log)
    }

    /// As [`start`](Self::start), with the `tor` that `find` gives.
    pub fn start_with(
        find: FindTor,
        relay_dir: &Path,
        virtual_port: u16,
        inbox: Place,
        socks: bool,
        access: FindAccess,
        log: Log,
    ) -> Result<OnionService, String> {
        // Tor may run in another folder, so it is told full paths.
        let relay_dir = std::path::absolute(relay_dir).map_err(|e| format!("cannot find {}: {e}", relay_dir.display()))?;
        Self::keep(Setup { find, access, relay_dir, service: Some((virtual_port, inbox)), log }, socks)
    }

    /// Only the Tor of the inbox in `relay_dir`, without its onion service: nobody can reach you, or
    /// see that you are online, but you can reach others through its SOCKS5 port. `address` is empty.
    /// Of `access`, only whose inboxes you can find counts.
    ///
    /// It has the same data folder, so it enters the Tor network where you always do.
    pub fn unpublished(relay_dir: &Path, access: FindAccess, log: Log) -> Result<OnionService, String> {
        Self::unpublished_with(Arc::new(crate::tor_bundle::locate), relay_dir, access, log)
    }

    /// As [`unpublished`](Self::unpublished), with the `tor` that `find` gives.
    pub fn unpublished_with(find: FindTor, relay_dir: &Path, access: FindAccess, log: Log) -> Result<OnionService, String> {
        let relay_dir = std::path::absolute(relay_dir).map_err(|e| format!("cannot find {}: {e}", relay_dir.display()))?;
        Self::keep(Setup { find, access, relay_dir, service: None, log }, true)
    }

    /// One that another part of Chatty keeps running (see `crate::parts`). `look` asks it now and then how often it
    /// was started again so far (None: it doesn't say), and `end` has it end.
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn kept_elsewhere(
        address: String,
        socks: Place,
        mut look: impl FnMut() -> Option<u32> + Send + 'static,
        end: impl FnOnce() + Send + 'static,
    ) -> Result<OnionService, String> {
        let process = Arc::new(Process::default());
        let (restarted, restarts) = watch::channel(0);
        let own = process.clone();
        let keeper = std::thread::Builder::new().name("tor".into()).spawn(move || {
            while !own.stopped_within(ASK_ACCESS_EVERY) {
                if let Some(times) = look() {
                    restarted.send_if_modified(|before| std::mem::replace(before, times) != times);
                }
            }
            end();
        });
        let keeper = Some(keeper.map_err(|e| format!("cannot watch over Tor: {e}"))?);
        Ok(OnionService { process, keeper, address, socks: Some(socks), restarts })
    }

    fn keep(setup: Setup, socks: bool) -> Result<OnionService, String> {
        let socks = if socks { Socks::in_folder(&setup.relay_dir)? } else { Socks::No };
        let process = Process::registered();
        // Chatty may have been killed and started again: its last Tor still has the data folder for a moment.
        let deadline = Instant::now() + LEFTOVER_TIME;
        let started = loop {
            match setup.start(&process, &socks, false) {
                Err(why) if why.contains("same data directory") && Instant::now() < deadline => {}
                result => break result?,
            }
        };
        let (address, socks) = (started.address.clone(), started.socks.clone());
        let (restarted, restarts) = watch::channel(0);
        let mut service = OnionService { process: process.clone(), keeper: None, address, socks, restarts };
        let keeper = std::thread::Builder::new().name("tor".into()).spawn(move || setup.keep_running(&process, started, &restarted));
        // (if it fails, dropping `service` ends Tor)
        service.keeper = Some(keeper.map_err(|e| format!("cannot watch over Tor: {e}"))?);
        Ok(service)
    }
}

impl Drop for OnionService {
    fn drop(&mut self) {
        self.process.stop();
        if let Some(keeper) = self.keeper.take() {
            let _ = keeper.join(); // it was starting Tor again, perhaps: that one ends too
        }
    }
}

/// A Tor that runs for a moment, only to go out through: it offers no onion service,
/// and what it learns of the network is forgotten when it ends, with this value.
///
/// With [bridges](crate::bridges) set, it too reaches the network only through them.
pub struct WayOut {
    process: Arc<Process>,
    /// Where it takes connections (SOCKS5), on this computer.
    pub socks: Place,
    _data: tempfile::TempDir,
}

impl WayOut {
    /// Start `program`, with its data in a new folder in `folder`, and wait (blocking) until it
    /// is connected to the Tor network.
    pub fn start(program: Program, folder: &Path) -> Result<WayOut, String> {
        let data = tempfile::Builder::new().prefix(".way-out-").tempdir_in(folder);
        let data = data.map_err(|e| format!("cannot write to {}: {e}", folder.display()))?;
        let relay_dir = std::path::absolute(data.path()).map_err(|e| format!("cannot find {}: {e}", data.path().display()))?;
        let find: FindTor = Arc::new(move || Ok(program.clone()));
        let setup = Setup { find, access: crate::tor_auth::nobody(), relay_dir, service: None, log: crate::logging::silent() };
        let socks = Socks::in_folder(&setup.relay_dir)?;
        let process = Process::registered();
        let started = setup.start(&process, &socks, false)?;
        // (from here on, dropping it ends Tor)
        let way = WayOut { process, socks: started.socks.clone().ok_or("Tor opened no SOCKS port")?, _data: data };
        let deadline = Instant::now() + WAY_OUT_TIMEOUT;
        while !started.said.lock().unwrap().connected {
            if let Some(how) = way.process.ended() {
                return Err(format!("Tor stopped ({how})"));
            }
            if Instant::now() >= deadline {
                return Err("Tor did not connect in time".into());
            }
            if way.process.stopped_within(Duration::from_millis(100)) {
                return Err("Chatty is ending".into());
            }
        }
        Ok(way)
    }
}

impl Drop for WayOut {
    fn drop(&mut self) {
        self.process.stop();
    }
}

/// An empty file for Tor to read, which goes when this is dropped.
#[cfg(not(target_os = "linux"))]
struct NoSettings {
    /// (closed first: on Windows no file goes that is held so)
    _held: std::fs::File,
    path: tempfile::TempPath,
}

/// Make one in `folder`. On Windows nobody can write to it, or put another in its place, while it is there.
#[cfg(not(target_os = "linux"))]
fn no_settings(folder: &Path) -> io::Result<NoSettings> {
    let file = tempfile::Builder::new().prefix("defaults-").make_in(folder, |path| {
        let mut new = std::fs::OpenOptions::new();
        new.write(true).create_new(true);
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut new, 1); // FILE_SHARE_READ
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut new, 0o600);
        new.open(path)
    })?;
    let (_held, path) = file.into_parts();
    Ok(NoSettings { _held, path })
}

impl Setup {
    /// Start Tor again whenever it dies, or others have access, until it is to end.
    fn keep_running(&self, process: &Process, first: Started, restarted: &watch::Sender<u32>) {
        let (address, bridged) = (first.address.clone(), first.bridged);
        let socks = first.socks.clone().map_or(Socks::No, Socks::This);
        let (mut running, mut since, mut failures, mut told) = (Some(first), Instant::now(), 0, false);
        let mut on_purpose = false;
        loop {
            if let Some(started) = running.take() {
                let again = self.watch(process, &started, since);
                process.kill(); // and forget it, if it ended already
                let Some(again) = again else { return };
                if since.elapsed() >= RAN_WELL {
                    failures = 0;
                }
                on_purpose = matches!(again, Again::Access);
                match again {
                    Again::Ended(how) => {
                        let cut_off = if self.service.is_some() { "friends cannot reach you" } else { "you cannot reach your friends" };
                        let why = format!("Tor stopped ({how}): {cut_off} until it runs again. Starting it again");
                        (self.log)(Level::Warning, &why);
                    }
                    Again::Access => (self.log)(Level::Info, "Your friends changed: starting Tor again"),
                }
            }
            let wait = if on_purpose && !told { Duration::ZERO } else { RESTART_AFTER[failures.min(RESTART_AFTER.len() - 1)] };
            if process.stopped_within(wait) {
                return;
            }
            failures += usize::from(!on_purpose || told);
            match self.start(process, &socks, bridged) {
                Ok(started) if started.address == address => {
                    // As loud as what it follows: else you would think you are still cut off.
                    let level = if on_purpose && !told { Level::Info } else { Level::Warning };
                    let who = if self.service.is_some() { "friends can reach you" } else { "you can reach your friends" };
                    (self.log)(level, &format!("Tor runs again: {who} in a minute or so"));
                    (running, since, told) = (Some(started), Instant::now(), false);
                    restarted.send_modify(|times| *times += 1);
                }
                Ok(_) => {
                    process.kill();
                    let why = "Tor is not started again: the onion service's keys were changed. Restart Chatty";
                    return (self.log)(Level::Warning, why);
                }
                Err(_) if process.stopping() => return,
                Err(_) if told => {} // it goes on trying
                Err(why) => {
                    // (what Tor itself said follows on more lines, and may name addresses)
                    let why = why.lines().next().unwrap_or_default().trim_end_matches(':');
                    (self.log)(Level::Warning, &format!("Tor does not start again yet ({why}). Chatty keeps trying"));
                    told = true;
                }
            }
        }
    }

    /// Wait until a Tor that was `started` has to be started again: why. None: it is to end now.
    fn watch(&self, process: &Process, started: &Started, since: Instant) -> Option<Again> {
        let (mut slow, mut asked) = (false, Instant::now());
        #[cfg(target_os = "linux")]
        let mut told = None;
        loop {
            #[cfg(target_os = "linux")]
            if let Some(stranger) = process.lock().stranger.take().filter(|stranger| told != Some(*stranger)) {
                told = Some(stranger);
                let why = format!(
                    "{}. So you reach nobody new. Close Chatty, and find out what that program is before you open it again",
                    another(stranger)
                );
                (self.log)(Level::Warning, &why);
            }
            if process.stopped_within(LOOK_EVERY) {
                return None;
            }
            if let Some(how) = process.ended() {
                return Some(Again::Ended(how));
            }
            if started.said.lock().unwrap().told_to_reload {
                return Some(Again::Access); // it read the keys' folders again, where only nobody's is left
            }
            if asked.elapsed() >= ASK_ACCESS_EVERY {
                if self.access() != started.access {
                    return Some(Again::Access);
                }
                asked = Instant::now();
            }
            if !slow && since.elapsed() >= CONNECT_SOON && !started.said.lock().unwrap().connected {
                slow = true;
                let why = if started.bridged {
                    "Tor has not connected through your bridges yet: they may be offline or blocked. Chatty keeps trying; try others"
                } else {
                    "Tor has not connected yet: this computer may be offline, or Tor blocked here (then bridges help, see Chatty's guide)"
                };
                (self.log)(Level::Warning, why);
            }
        }
    }

    /// Start Tor once. With `bridges_only`, not without bridges.
    fn start(&self, process: &Process, socks: &Socks, bridges_only: bool) -> Result<Started, String> {
        let program = (self.find)()?;
        let bridges = Bridges::find(&self.relay_dir)?;
        if bridges_only && bridges.is_none() {
            return Err("your bridges are gone, and Tor is not started without them".into());
        }
        for dir in self.service.iter().map(|_| self.onion_dir()).chain([self.data_dir()]) {
            crate::keystore::make_private_dir(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        let access = self.access();
        // Proof of work against floods of introductions needs a Tor built with
        // it; without it, Tor's older defence alone.
        let mut result = self.try_start(process, &program, bridges.as_ref(), socks, &access, true);
        if result.as_ref().is_err_and(|why| why.contains("PoW")) {
            result = self.try_start(process, &program, bridges.as_ref(), socks, &access, false);
        }
        if result.is_err() {
            process.kill();
        }
        result
    }

    /// Who has access now. Without an onion service, there is nothing for friends to find.
    fn access(&self) -> Access {
        let access = (self.access)();
        if self.service.is_some() {
            access
        } else {
            Access { friends: Default::default(), ..access }
        }
    }

    fn onion_dir(&self) -> PathBuf {
        self.relay_dir.join("onion")
    }

    fn data_dir(&self) -> PathBuf {
        self.relay_dir.join("tor")
    }

    fn try_start(
        &self,
        process: &Process,
        program: &Program,
        bridges: Option<&Bridges>,
        socks: &Socks,
        access: &Access,
        proof_of_work: bool,
    ) -> Result<Started, String> {
        // (its arguments: which program it is comes last)
        let mut command = Command::new("tor");
        // Settings of its own only: never the system's torrc (whose SocksPort
        // the system's Tor already uses), nor one that somebody put in the data
        // folder. What Tor reads as a file comes from here (its standard
        // input), and its defaults from an empty file with a name nobody knew.
        #[cfg(not(target_os = "linux"))]
        let defaults = no_settings(&self.data_dir()).map_err(|e| format!("cannot write to {}: {e}", self.data_dir().display()))?;
        #[cfg(not(target_os = "linux"))]
        let defaults = &*defaults.path;
        // (on Linux it is in memory, sealed)
        #[cfg(target_os = "linux")]
        let sealed = [crate::sealed::Sealed::note("Tor's settings", b"").map_err(|e| {
            let (crate::sealed::Cannot::Ever(why) | crate::sealed::Cannot::Now(why)) = e;
            why
        })?];
        #[cfg(target_os = "linux")]
        let defaults = sealed[0].path();
        command.args(["-f", "-", "--defaults-torrc"]).arg(defaults);
        // Connections with different SOCKS credentials get circuits of their
        // own (IsolateSOCKSAuth, on by default).
        let port = match socks {
            Socks::No => "0".into(),
            // (with the errors that say why an onion service cannot be reached)
            Socks::Any => "127.0.0.1:auto ExtendedErrors".into(),
            Socks::This(place) => {
                let mut port = place.for_tor();
                port.push(" ExtendedErrors");
                port
            }
        };
        command.arg("--SocksPort").arg(port).args(["--Log", "notice stdout"]);
        // Told to read its settings again (as when the system's Tors all are), it would find
        // none, and go on without your bridges.
        command.args(["--__ReloadTorrcOnSIGHUP", "0"]);
        command.arg("--DataDirectory").arg(self.data_dir());
        // (there until Tor has read them, or this fails)
        let keys = Files::write(self.service.as_ref().map(|_| self.onion_dir()).as_deref(), &self.data_dir(), access);
        let keys = keys.map_err(|e| format!("cannot write down for Tor who may find whom: {e}"))?;
        if let Some(own) = &keys.own {
            command.arg("--ClientOnionAuthDir").arg(own);
        }
        if let Some((virtual_port, inbox)) = &self.service {
            command.arg("--HiddenServiceDir").arg(self.onion_dir());
            let mut leads = std::ffi::OsString::from(format!("{virtual_port} "));
            leads.push(inbox.for_tor());
            command.arg("--HiddenServicePort").arg(leads);
            command.args(["--HiddenServiceExportCircuitID", "haproxy"]);
            // A few connections per circuit, else Tor closes the circuit: a stranger
            // must build new circuits, which costs real work, to open more.
            command.args(["--HiddenServiceMaxStreams", "16", "--HiddenServiceMaxStreamsCloseCircuit", "1"]);
            command.args(["--HiddenServiceEnableIntroDoSDefense", "1"]);
            if proof_of_work {
                command.args(["--HiddenServicePoWDefensesEnabled", "1"]);
            }
        }
        command.arg("--__OwningControllerProcess").arg(std::process::id().to_string());
        // Bridges are for you alone: others on this computer can see a program's arguments.
        let mut settings = String::new();
        let mut memory = Memory::Closed;
        if let Some(bridges) = bridges {
            let ports = self.start_lyrebird(process, program, bridges, &mut memory)?;
            settings = bridges.settings_with(program, &mut command, ports.as_ref())?;
            (self.log)(Level::Info, &format!("Tor connects only through your bridges ({})", bridges.len()));
        }
        let prepare = |tor: &mut Command| {
            keys.hand_to(tor);
            #[cfg(target_os = "linux")]
            crate::sealed::hand_on(tor, &sealed);
            tor.args(command.get_args());
            if let Some(folder) = command.get_current_dir() {
                tor.current_dir(folder);
            }
            tor.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        };

        // (before the lock: copying takes a moment, and `stop_all` doesn't wait)
        #[cfg(target_os = "linux")]
        let copy = program.sealed();
        let (stdin, streams) = process.hold(|state| {
            #[cfg(target_os = "linux")]
            let (mut child, tors) = launch("Tor", copy, || program.command(), prepare)?;
            #[cfg(not(target_os = "linux"))]
            let (mut child, tors) = {
                let mut tor = program.command();
                prepare(&mut tor);
                let why =
                    if cfg!(windows) { "on Windows other programs can open it as it starts" } else { "Chatty closes it only on Linux" };
                let child = crate::hardening::spawn_closed(&mut tor).map_err(|e| format!("cannot start tor: {e}"))?;
                (child, Memory::NotHere(why.into()))
            };
            if memory == Memory::Closed {
                memory = tors;
            }
            let streams =
                [child.stdout.take().map(|s| Box::new(s) as Box<dyn io::Read + Send>), child.stderr.take().map(|s| Box::new(s) as _)];
            let stdin = child.stdin.take();
            state.child = Some(child);
            #[cfg(target_os = "linux")]
            {
                state.own = program.own;
                state.socks = match socks {
                    Socks::This(Place::Socket(path)) => Some(path.clone()),
                    _ => None,
                };
            }
            Ok((stdin, streams))
        })?;
        // (If Tor died already, that is found below.)
        if let Some(mut stdin) = stdin {
            std::thread::spawn(move || stdin.write_all(settings.as_bytes()));
        }

        let said = Arc::new(Mutex::new(Said::default()));
        let (open, output) = channel::<()>();
        for stream in streams.into_iter().flatten() {
            let (said, log, open) = (said.clone(), self.log.clone(), open.clone());
            std::thread::spawn(move || {
                let _open = open; // dropped with the stream's end
                                  // Bytes, not text: folders' names in it may be in any encoding, and Tor must
                                  // always find somebody reading.
                let (mut stream, mut line) = (io::BufReader::new(stream), Vec::new());
                while stream.read_until(b'\n', &mut line).is_ok_and(|read| read > 0) {
                    let text = String::from_utf8_lossy(&line);
                    said.lock().unwrap().hear(printed(text.trim_end()), &log);
                    line.clear();
                }
            });
        }
        drop(open);

        let result = self.wait_until_set_up(process, &said, &output, socks);
        drop(keys);
        // Once more, now that it runs: a program can open its own memory.
        #[cfg(target_os = "linux")]
        let result = result.and_then(|set_up| {
            if memory == Memory::Closed {
                let state = process.lock();
                for (name, child) in [("Tor", &state.child), ("lyrebird", &state.lyrebird)] {
                    child.as_ref().map_or(Ok(Memory::Closed), |child| closed(name, child))?;
                }
            }
            Ok(set_up)
        });
        if result.is_ok() {
            memory_is(memory.clone());
            let last = process.lock().memory.replace(memory.clone());
            // (what was so from the start is in the line on your protection)
            if let (Some(Memory::Closed), Memory::Open(why)) = (last, &memory) {
                (self.log)(Level::Warning, &format!("other programs of yours can read the memory of Tor now: {why}"));
            }
        }
        match result {
            Ok((address, socks)) => Ok(Started { address, socks, bridged: bridges.is_some(), access: access.clone(), said }),
            Err(why) => {
                process.kill();
                Err(why)
            }
        }
    }

    /// Start the lyrebird that `bridges` need, and wait until it takes connections: where. None: they
    /// need none, or Tor has to start it, as Chatty can't start it closed to other programs.
    ///
    /// Tor would start it from its file, which any program of yours can read, and so its memory too.
    #[cfg(target_os = "linux")]
    fn start_lyrebird(
        &self,
        process: &Process,
        program: &Program,
        bridges: &Bridges,
        memory: &mut Memory,
    ) -> Result<Option<Ports>, String> {
        use crate::sealed::Cannot;
        let disguises = bridges.disguises(program)?;
        if disguises.is_empty() {
            return Ok(None);
        }
        let copy = match program.sealed_transports() {
            None => return Ok(None), // (`settings_with` says what is missing)
            Some(Err(Cannot::Ever(why))) => {
                *memory = Memory::Open(why);
                return Ok(None);
            }
            Some(copy) => copy,
        };
        let prepare = |command: &mut Command| {
            command.env("TOR_PT_MANAGED_TRANSPORT_VER", "1").env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1");
            command.env("TOR_PT_CLIENT_TRANSPORTS", disguises.join(","));
            command.env("TOR_PT_STATE_LOCATION", self.data_dir().join("pt_state")); // (where Tor has it)
            command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        };
        let output = process.hold(|state| {
            let usual = || program.command_for(program.transports.as_deref().unwrap_or(Path::new("lyrebird")).as_os_str());
            let (mut child, how) = launch("lyrebird", copy, usual, prepare)?;
            let output = child.stdout.take().ok_or("lyrebird has no output");
            // (one that is there already was for a Tor that did not start)
            if let Some(mut last) = state.lyrebird.replace(child) {
                end(&mut last);
                let _ = last.wait();
            }
            *memory = how;
            Ok(output?)
        })?;
        let (send, lines) = channel();
        std::thread::spawn(move || {
            // Read to its end, as it must always find somebody reading.
            let (mut output, mut line) = (io::BufReader::new(output), Vec::new());
            while output.read_until(b'\n', &mut line).is_ok_and(|read| read > 0) {
                let _ = send.send(crate::bridges::hear(&String::from_utf8_lossy(&line)));
                line.clear();
            }
        });
        const FAILED: &str = "lyrebird, which your bridges need, did not start";
        let (mut ports, deadline) = (Ports::new(), Instant::now() + ONION_START_TIMEOUT);
        loop {
            match lines.recv_timeout(Duration::from_millis(100)) {
                Ok(Heard::Port(name, port)) => _ = ports.insert(name, port),
                Ok(Heard::Done) if disguises.iter().all(|name| ports.contains_key(name)) => return Ok(Some(ports)),
                Ok(Heard::Done | Heard::Failed) | Err(RecvTimeoutError::Disconnected) => return Err(FAILED.into()),
                Ok(Heard::Other) | Err(RecvTimeoutError::Timeout) => {}
            }
            if process.stopping() {
                return Err("Chatty is ending".into());
            }
            if Instant::now() >= deadline {
                return Err(FAILED.into());
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn start_lyrebird(&self, _: &Process, _: &Program, _: &Bridges, _: &mut Memory) -> Result<Option<Ports>, String> {
        Ok(None) // Tor starts it
    }

    /// Wait until the keys are loaded, Tor took its settings (it started bootstrapping),
    /// and opened its SOCKS port, if it is to have one.
    fn wait_until_set_up(
        &self,
        process: &Process,
        said: &Mutex<Said>,
        output: &Receiver<()>,
        socks: &Socks,
    ) -> Result<(String, Option<Place>), String> {
        let hostname = self.onion_dir().join("hostname");
        let deadline = Instant::now() + ONION_START_TIMEOUT;
        loop {
            let (started, address, key_refused) = {
                let said = said.lock().unwrap();
                (said.started, said.socks.clone(), said.key_refused)
            };
            if key_refused {
                // It would go on without that key; without any, everybody could find the service.
                return Err("Tor did not take the keys of who may find you, so it is not used".into());
            }
            let address = match socks {
                Socks::No => None,
                Socks::Any => address.as_deref().and_then(loopback_port).map(Place::Port),
                Socks::This(wanted) => address.filter(|said| *said == printed(&wanted.to_string())).map(|_| wanted.clone()),
            };
            let opened = matches!(socks, Socks::No) || address.is_some();
            if started && opened && self.service.is_none() {
                return Ok((String::new(), address));
            }
            if started && opened {
                if let Ok(text) = std::fs::read_to_string(&hostname) {
                    let onion = text.trim().to_owned();
                    check_onion(&onion).map_err(|e| format!("Tor wrote an unexpected onion address: {e}"))?;
                    return Ok((onion, address));
                }
            }
            if let Some(status) = process.ended() {
                let _ = output.recv_timeout(Duration::from_secs(1)); // the last lines
                let said: Vec<String> =
                    said.lock().unwrap().lines.iter().filter(|l| l.contains("[warn]") || l.contains("[err]")).cloned().collect();
                let said = if said.is_empty() { "it said nothing".to_owned() } else { said.join("\n") };
                return Err(format!("tor stopped ({status}) before it was set up:\n{said}"));
            }
            if Instant::now() >= deadline {
                return Err(format!("tor was not set up within {} seconds", ONION_START_TIMEOUT.as_secs()));
            }
            if process.stopped_within(Duration::from_millis(100)) {
                return Err("Chatty is ending".into());
            }
        }
    }
}

/// What a Tor has said so far.
#[derive(Default)]
struct Said {
    /// It took its settings and is connecting.
    started: bool,
    connected: bool,
    /// It left out a key of someone who may find the onion service.
    key_refused: bool,
    /// It was told to read its settings again (SIGHUP), and the keys with them.
    told_to_reload: bool,
    /// Where it takes connections, in its own words.
    socks: Option<String>,
    /// The last lines, to explain a failure.
    lines: VecDeque<String>,
}

impl Said {
    fn hear(&mut self, line: String, log: &Log) {
        if let Some(address) = socks_listener(&line) {
            self.socks.get_or_insert(address);
        }
        if line.contains("Bootstrapped") {
            self.started = true;
        }
        // (The other such warning is about a friend's service that does not let you find it.)
        let about_keys = line.contains("[warn]") && line.to_ascii_lowercase().contains("client authorization");
        self.key_refused |= about_keys && !line.contains("requested onion address");
        self.told_to_reload |= line.contains("Received reload signal");
        if line.contains("Bootstrapped 100%") {
            self.connected = true;
            log(Level::Info, "Tor is connected: friends can reach you once your address is published (a minute or so)");
        } else if line.contains("[warn]") || line.contains("[err]") {
            log(Level::Debug, &format!("tor: {}", without_places(&line)));
        }
        if self.lines.len() >= TOR_OUTPUT_KEPT {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }
}

/// What Tor warns of, for the log: every word that could say where somebody is (an address, a
/// name, a relay's fingerprint, a circuit's number, a folder) left out.
fn without_places(line: &str) -> String {
    let start = line.find("[warn]").or_else(|| line.find("[err]")).unwrap_or(0);
    let plain = |word: &str| {
        let word = word.trim_end_matches(['.', ',', ':', ';', '!', '?', ')', '"', '\'']);
        !word.contains(|c: char| c.is_ascii_digit() || matches!(c, '.' | ':' | '/' | '\\' | '$' | '~' | '@' | '='))
    };
    line[start..].split_whitespace().map(|word| if plain(word) { word } else { "…" }).collect::<Vec<_>>().join(" ")
}

/// A line of Tor's, as Chatty keeps it.
fn printed(line: &str) -> String {
    crate::protocol::printable(line, 300)
}

/// The place in Tor's line `... Opened Socks listener connection (ready) on PLACE`.
fn socks_listener(line: &str) -> Option<String> {
    const OPENED: &str = "Opened Socks listener connection (ready) on ";
    line.split_once(OPENED).map(|(_, place)| place.trim().to_owned())
}

/// The address and port that `place` is. Only one on this computer counts.
fn loopback_port(place: &str) -> Option<SocketAddr> {
    let address: SocketAddr = place.parse().ok()?;
    (address.ip().is_loopback() && address.port() != 0).then_some(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tor's socket file is one of Chatty's folder, where any program of yours can put another.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_the_tor_that_was_started_is_spoken_to() {
        use std::os::unix::{net::UnixListener, process::CommandExt};
        const NAME: &str = "tor::tests::only_the_tor_that_was_started_is_spoken_to";
        if let Some(path) = std::env::var_os("CHATTY_TEST_STANDS_FOR_TOR") {
            let listener = UnixListener::bind(path).unwrap();
            return listener.incoming().take(20).for_each(drop);
        }
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join(SOCKS_SOCKET);
        let place = Place::Socket(path.clone());
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        // Both ways to connect: in a Chatty that is one process, and in the launcher.
        let dial = || {
            let one = runtime.block_on(place.dial()).map(drop).map_err(|e| e.to_string());
            assert_eq!(one, connect_to_own(&path).map(drop).map_err(|e| e.to_string()));
            one
        };
        let start = |script: &str, own: bool| {
            let _ = std::fs::remove_file(&path);
            let mut command = Command::new("sh");
            command.args(["-c", script]).arg(std::env::current_exe().unwrap()).args(["--exact", NAME]);
            let child = command.env("CHATTY_TEST_STANDS_FOR_TOR", &path).stdout(Stdio::null()).process_group(0).spawn().unwrap();
            while std::os::unix::net::UnixStream::connect(&path).is_err() {
                std::thread::sleep(Duration::from_millis(10));
            }
            let process = Process::registered();
            *process.lock() = State { child: Some(child), socks: Some(path.clone()), own, ..State::default() };
            process
        };
        let itself = "exec \"$0\" \"$@\"";
        let around = "\"$0\" \"$@\" & wait";

        let tor = start(itself, true);
        assert_eq!(dial(), Ok(()));
        std::fs::remove_file(&path).unwrap();
        let _other = UnixListener::bind(&path).unwrap();
        let refused = dial().unwrap_err();
        let who = format!("another program (process {}) has taken the place of Chatty's Tor", std::process::id());
        assert!(refused.contains(&who), "{refused}");
        assert_eq!(tor.lock().stranger, Some(std::process::id()));
        tor.stop();
        drop(tor);
        assert!(dial().unwrap_err().contains("started no Tor there"));

        // A script around Tor may be what you set in CHATTY_TOR, but Chatty's own Tor is one process.
        for (own, expected) in [(false, true), (true, false)] {
            let tor = start(around, own);
            assert_eq!(dial().is_ok(), expected, "{own}");
            tor.stop();
        }

        // Whoever only joined that script's group was not started by it.
        let tor = start(around, false);
        let group = tor.lock().child.as_ref().unwrap().id();
        std::fs::remove_file(&path).unwrap();
        let mut joined = Command::new(std::env::current_exe().unwrap());
        joined.args(["--exact", NAME]).env("CHATTY_TEST_STANDS_FOR_TOR", &path).stdout(Stdio::null()).process_group(group as i32);
        let mut joined = joined.spawn().unwrap();
        while std::os::unix::net::UnixStream::connect(&path).is_err() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let refused = dial().unwrap_err();
        assert!(refused.contains(&format!("another program (process {})", joined.id())), "{refused}");
        let _ = joined.kill();
        joined.wait().unwrap();
        tor.stop();
    }

    const ONION_EXAMPLE: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    #[test]
    fn onion_names() {
        assert!(is_onion(ONION_EXAMPLE));
        assert!(!is_onion(".onion"));
        // the same name to a resolver: known for what it is, and refused
        let dotted = format!("{ONION_EXAMPLE}.");
        assert!(is_onion(&dotted) && check_onion(&dotted).is_err());
        assert!(!is_onion("relay.example.org"));
        assert_eq!(check_onion(ONION_EXAMPLE), Ok(()));
        // a version 2 name, a wrong letter, a wrong length, a wrong version
        assert!(check_onion("expyuzz4wqqyqhjn.onion").is_err());
        assert!(check_onion(&ONION_EXAMPLE.replace('2', "1")).is_err());
        assert!(check_onion(&ONION_EXAMPLE.replacen('2', "", 1)).is_err());
        assert!(check_onion(&ONION_EXAMPLE.replace("53wid", "53wia")).is_err());
    }

    #[test]
    fn the_socks_port_is_read_from_tors_log() {
        let port = |line: &str| loopback_port(&socks_listener(line)?);
        let line = "Dec 18 12:11:10.107 [notice] Opened Socks listener connection (ready) on 127.0.0.1:40473";
        assert_eq!(port(line), Some("127.0.0.1:40473".parse().unwrap()));
        assert_eq!(port("[notice] Opening Socks listener on 127.0.0.1:0"), None);
        assert_eq!(port("[notice] Opened Socks listener connection (ready) on 0.0.0.0:9050"), None);
        assert_eq!(port("[notice] Opened Socks listener connection (ready) on 10.0.0.1:9050"), None);
        assert_eq!(port("[notice] Opened Socks listener connection (ready) on 127.0.0.1:0"), None);
        assert_eq!(port("[notice] Socks listener listening on port 40473."), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_files_path_is_quoted_for_tor() {
        assert_eq!(Place::Socket("/a b/c\"d\\e".into()).for_tor(), r#"unix:"/a b/c\"d\\e""#);
        assert_eq!(Place::here(7).for_tor(), "127.0.0.1:7");
    }

    #[test]
    fn tors_warnings_name_no_place() {
        let shown = without_places(
            "Dec 18 12:11:10.107 [warn] Problem bootstrapping. Stuck at 5% (conn): Connecting. (Connection refused; host \
             0123456789ABCDEF0123456789ABCDEF01234567 at 192.0.2.1:443), circuit 7, \"relay.example\", x.onion, [2001:db8::1], /home/me",
        );
        assert_eq!(
            shown,
            "[warn] Problem bootstrapping. Stuck at … (conn): Connecting. (Connection refused; host … at … circuit … … … … …"
        );
    }

    #[test]
    fn loopback() {
        assert!(is_loopback("127.0.0.1") && is_loopback("::1") && is_loopback("127.1.2.3"));
        assert!(!is_loopback("localhost"), "a name is looked up, perhaps on another computer");
        assert!(!is_loopback("10.0.0.1") && !is_loopback("relay.example.org"));
    }

    #[test]
    fn only_this_computer_is_dialed() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        for elsewhere in ["192.0.2.1:9050", "0.0.0.0:9050", "[2001:db8::1]:9050", "[::ffff:192.0.2.1]:9050"] {
            let address: SocketAddr = elsewhere.parse().unwrap();
            let refused = runtime.block_on(dial_here(address)).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{elsewhere}");
            assert!(matches!(runtime.block_on(connect(&address.into(), ONION_EXAMPLE, 1)), Err(TorError::Proxy(_))));
        }
    }

    #[test]
    fn names_go_to_tor_unresolved() {
        let request = connect_request("relay.example.org", 7878).unwrap();
        assert_eq!(&request[..5], &[5, 1, 0, DOMAIN, 17]);
        assert_eq!(&request[5..22], b"relay.example.org");
        assert_eq!(&request[22..], &7878u16.to_be_bytes());
        assert_eq!(connect_request("1.2.3.4", 1).unwrap(), [5, 1, 0, IPV4, 1, 2, 3, 4, 0, 1]);
        assert_eq!(connect_request("::1", 1).unwrap()[3], IPV6);
        assert!(connect_request(&"a".repeat(256), 1).is_err());
    }

    fn reply(bytes: &[u8]) -> Result<(), TorError> {
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        runtime.block_on(read_reply(&mut &bytes[..]))
    }

    #[test]
    fn replies_are_read_strictly() {
        assert!(reply(&[5, 0, 0, IPV4, 0, 0, 0, 0, 0, 0]).is_ok());
        assert!(reply(&[5, 0, 0, IPV6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_ok());
        assert!(reply(&[5, 0, 0, DOMAIN, 1, b'a', 0, 0]).is_ok());
        assert!(matches!(reply(&[5, 5, 0, IPV4, 0, 0, 0, 0, 0, 0]), Err(TorError::Refused)));
        assert!(matches!(reply(&[5, 0xf0, 0, IPV4, 0, 0, 0, 0, 0, 0]), Err(TorError::Unreachable(_))));
        for bad in [&[4, 0, 0, IPV4][..], &[5, 0, 1, IPV4], &[5, 0, 0, 9], &[5, 0, 0, IPV4, 0], &[]] {
            assert!(matches!(reply(bad), Err(TorError::Proxy(_))), "{bad:?}");
        }
    }
}
