// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A link between two of Chatty's processes (Linux): whole messages, each with at most one thing handed over.
//!
//! It is made before the processes are, and has no name or place where another program could find it.
#![allow(unsafe_code)]

use std::io::{self, Error};
use std::marker::PhantomData;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

use super::wire::{Malformed, Wire, HEADER};
pub use super::{TRIES, TRY};
use crate::tor::Link;

/// Room for what comes with a message: more than one descriptor, so that one too many is seen (and closed).
const EXTRA: usize = 64;

/// What one part hands over to another: a stream, or what takes connections.
#[derive(Debug)]
pub struct Handed(OwnedFd);

impl<T: Into<OwnedFd>> From<T> for Handed {
    fn from(given: T) -> Handed {
        Handed(given.into())
    }
}

/// What takes connections.
pub enum Listens {
    Port(tokio::net::TcpListener),
    Socket(tokio::net::UnixListener),
}

impl Handed {
    /// As a stream, for the runtime that this is called in.
    pub fn stream(self) -> io::Result<Link> {
        if self.is_port()? {
            let stream = std::net::TcpStream::from(self.0);
            stream.set_nonblocking(true)?;
            return tokio::net::TcpStream::from_std(stream).map(Link::Port);
        }
        let stream = std::os::unix::net::UnixStream::from(self.0);
        stream.set_nonblocking(true)?;
        tokio::net::UnixStream::from_std(stream).map(Link::Socket)
    }

    /// As a file, which it was when the launcher opened it.
    pub fn file(self) -> std::fs::File {
        self.0.into()
    }

    /// As what takes connections, for the runtime that this is called in.
    pub fn listener(self) -> io::Result<Listens> {
        if self.is_port()? {
            let listener = std::net::TcpListener::from(self.0);
            listener.set_nonblocking(true)?;
            return tokio::net::TcpListener::from_std(listener).map(Listens::Port);
        }
        let listener = std::os::unix::net::UnixListener::from(self.0);
        listener.set_nonblocking(true)?;
        tokio::net::UnixListener::from_std(listener).map(Listens::Socket)
    }

    /// Whether it is at a port, not at a socket file or between two processes. An error if it is no socket.
    fn is_port(&self) -> io::Result<bool> {
        let (mut family, mut size): (libc::c_int, _) = (0, size_of::<libc::c_int>() as libc::socklen_t);
        // SAFETY: writes one number into an integer of ours, whose size it is told.
        let asked = unsafe { libc::getsockopt(self.0.as_raw_fd(), libc::SOL_SOCKET, libc::SO_DOMAIN, (&raw mut family).cast(), &mut size) };
        if asked != 0 {
            return Err(Error::last_os_error());
        }
        Ok(family != libc::AF_UNIX)
    }
}

/// A stream between two processes: this one's end, and the one to hand over.
pub fn stream() -> io::Result<(Link, Handed)> {
    let (ours, theirs) = tokio::net::UnixStream::pair()?;
    Ok((Link::Socket(ours), theirs.into_std()?.into()))
}

/// Hand over a connection.
pub fn connection(stream: std::net::TcpStream) -> io::Result<Handed> {
    Ok(stream.into())
}

/// Hand over what takes connections, to the process at the other end of `_to`.
pub fn listener(listener: std::net::TcpListener, _to: &Channel) -> io::Result<Handed> {
    Ok(listener.into())
}

/// One end of a link, which waits for each message. It ends when nobody has the other end any more.
#[derive(Debug)]
pub struct Channel(OwnedFd);

impl AsRawFd for Channel {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// The two ends of a new one.
pub fn pair() -> io::Result<(Channel, Channel)> {
    let mut ends: [RawFd; 2] = [-1; 2];
    // SAFETY: writes two descriptors into an array of two.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, ends.as_mut_ptr()) } != 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: both were just made, and are nobody else's.
    let [a, b] = ends.map(|end| Channel(unsafe { OwnedFd::from_raw_fd(end) }));
    Ok((a, b))
}

impl Channel {
    /// Send a message. `handed` goes with it: it is for a message that [hands something over](Wire::hands_over).
    pub fn send<M: Wire>(&self, message: &M, handed: Option<Handed>) -> io::Result<()> {
        if message.hands_over() != handed.is_some() {
            return Err(Malformed.into());
        }
        let message = message.encode();
        if message.len() > HEADER + M::MAX {
            return Err(io::ErrorKind::InvalidInput.into()); // (the other end would take it for no Chatty's)
        }
        self.send_raw(&message, handed.as_ref().map(|handed| handed.0.as_fd()))
    }

    /// Send a message that hands nothing over, and wait for as long as `goes_on` says.
    pub fn send_while<M: Wire>(&self, message: &M, goes_on: impl Fn() -> bool) -> io::Result<()> {
        loop {
            match self.send(message, None) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && goes_on() => {}
                sent => return sent,
            }
        }
    }

    /// The next message, or None once the other end is gone.
    pub fn receive<M: Wire>(&self) -> io::Result<Option<(M, Option<Handed>)>> {
        let Some((message, handed)) = self.receive_raw(HEADER + M::MAX)? else { return Ok(None) };
        let message = M::decode(&message)?;
        if message.hands_over() != handed.is_some() {
            return Err(Malformed.into());
        }
        Ok(Some((message, handed)))
    }

    /// Send a question, and wait for its answer, but not for longer than one that stands still gets. Counted, not
    /// timed: a computer that slept, or a Chatty that you stopped yourself, was not asked meanwhile.
    /// (See [`Channel::wait_at_most`], with [`TRY`].)
    pub fn ask<Q: Wire, A: Wire>(&self, question: &Q) -> io::Result<Option<A>> {
        self.ask_for(question, TRIES)
    }

    /// The same, where a true answer may take `tries` times [`TRY`].
    pub fn ask_for<Q: Wire, A: Wire>(&self, question: &Q, tries: u32) -> io::Result<Option<A>> {
        self.send(question, None)?;
        let mut tried = 1;
        loop {
            match self.receive() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && tried < tries => tried += 1,
                answer => return answer.map(|answer| answer.map(|(answer, _)| answer)),
            }
        }
    }

    /// From now on, a message that does not come, or can't go, within this time is an error.
    pub fn wait_at_most(&self, time: Duration) -> io::Result<()> {
        let time = libc::timeval { tv_sec: time.as_secs() as libc::time_t, tv_usec: time.subsec_micros() as libc::suseconds_t };
        for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            let size = size_of_val(&time) as libc::socklen_t;
            // SAFETY: reads a timeval of ours, whose size it is told.
            if unsafe { libc::setsockopt(self.0.as_raw_fd(), libc::SOL_SOCKET, option, (&raw const time).cast(), size) } != 0 {
                return Err(Error::last_os_error());
            }
        }
        Ok(())
    }

    fn send_raw(&self, message: &[u8], handed: Option<BorrowedFd<'_>>) -> io::Result<()> {
        let mut part = libc::iovec { iov_base: message.as_ptr().cast_mut().cast(), iov_len: message.len() };
        let mut extra = [0u64; EXTRA / 8]; // (aligned as a header must be)
        let descriptor = size_of::<RawFd>() as libc::c_uint;
        // SAFETY: all zeros is a valid msghdr. What it points to outlives the call, which only reads it. The room
        // in `extra` is enough for one header with one descriptor, so CMSG_FIRSTHDR and CMSG_DATA stay in it.
        let sent = retried(|| unsafe {
            let mut header: libc::msghdr = std::mem::zeroed();
            (header.msg_iov, header.msg_iovlen) = (&mut part, 1);
            if let Some(handed) = handed {
                header.msg_control = extra.as_mut_ptr().cast();
                header.msg_controllen = libc::CMSG_SPACE(descriptor) as _;
                let first = libc::CMSG_FIRSTHDR(&header);
                ((*first).cmsg_level, (*first).cmsg_type) = (libc::SOL_SOCKET, libc::SCM_RIGHTS);
                (*first).cmsg_len = libc::CMSG_LEN(descriptor) as _;
                libc::CMSG_DATA(first).cast::<RawFd>().write_unaligned(handed.as_raw_fd());
            }
            libc::sendmsg(self.0.as_raw_fd(), &header, libc::MSG_NOSIGNAL)
        })?;
        // (a message goes as a whole or not at all)
        if sent == message.len() {
            Ok(())
        } else {
            Err(Malformed.into())
        }
    }

    fn receive_raw(&self, longest: usize) -> io::Result<Option<(zeroize::Zeroizing<Vec<u8>>, Option<Handed>)>> {
        let mut message = zeroize::Zeroizing::new(vec![0u8; longest]);
        let mut part = libc::iovec { iov_base: message.as_mut_ptr().cast(), iov_len: longest };
        let mut extra = [0u64; EXTRA / 8];
        // SAFETY: all zeros is a valid msghdr, and the call fills it in.
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        let length = retried(|| {
            (header.msg_iov, header.msg_iovlen) = (&mut part, 1);
            (header.msg_control, header.msg_controllen) = (extra.as_mut_ptr().cast(), EXTRA as _);
            // SAFETY: writes at most as much into `message` and `extra` as it is told that they have room for.
            unsafe { libc::recvmsg(self.0.as_raw_fd(), &mut header, libc::MSG_CMSG_CLOEXEC) }
        })?;
        // All that came is taken first, so that it is closed again whatever is wrong with the message.
        let mut handed = Vec::new();
        // SAFETY: the system filled in `header` and `extra`, and the macros stay in what it says that it wrote.
        // Each descriptor there is new in this process, and nobody else's.
        unsafe {
            let mut next = libc::CMSG_FIRSTHDR(&header);
            while !next.is_null() {
                if ((*next).cmsg_level, (*next).cmsg_type) == (libc::SOL_SOCKET, libc::SCM_RIGHTS) {
                    let count = ((*next).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / size_of::<RawFd>();
                    let data = libc::CMSG_DATA(next).cast::<RawFd>();
                    handed.extend((0..count).map(|at| Handed(OwnedFd::from_raw_fd(data.add(at).read_unaligned()))));
                }
                next = libc::CMSG_NXTHDR(&header, next);
            }
        }
        if header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 || handed.len() > 1 {
            return Err(Malformed.into());
        }
        if length == 0 {
            return Ok(None);
        }
        message.truncate(length);
        Ok(Some((message, handed.pop())))
    }
}

impl From<Malformed> for Error {
    fn from(why: Malformed) -> Error {
        Error::new(io::ErrorKind::InvalidData, why)
    }
}

/// Do it again if only a signal came between.
fn retried(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        match usize::try_from(call()) {
            Ok(done) => return Ok(done),
            Err(_) => {
                let error = Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

/// The two halves of a [`Channel`] in a runtime: it reads messages of the type `R`, and sends those of the type `S`.
pub fn split<R: Wire, S: Wire>(channel: Channel) -> io::Result<(Receiver<R>, Sender<S>)> {
    // SAFETY: only asks for the flags of our own descriptor, and sets them.
    unsafe {
        let flags = libc::fcntl(channel.0.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(channel.0.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(Error::last_os_error());
        }
    }
    // SAFETY: a channel owns its descriptor for as long as it is there, and never puts another in its place.
    let both = Arc::new(unsafe { AsyncFd::register(channel) }?);
    Ok((Receiver { channel: both.clone(), reads: PhantomData }, Sender { channel: both, sends: PhantomData }))
}

pub struct Receiver<R> {
    channel: Arc<AsyncFd<Channel>>,
    reads: PhantomData<fn() -> R>,
}

impl<R: Wire> Receiver<R> {
    /// The next message, or None once the other end is gone. Nothing is lost if this is dropped while it waits.
    pub async fn receive(&mut self) -> io::Result<Option<(R, Option<Handed>)>> {
        self.channel.async_io(Interest::READABLE, Channel::receive).await
    }
}

pub struct Sender<S> {
    channel: Arc<AsyncFd<Channel>>,
    sends: PhantomData<fn(S)>,
}

impl<S: Wire> Sender<S> {
    pub async fn send(&mut self, message: &S, handed: Option<Handed>) -> io::Result<()> {
        if message.hands_over() != handed.is_some() {
            return Err(Malformed.into());
        }
        let bytes = message.encode();
        self.channel.async_io(Interest::WRITABLE, |channel| channel.send_raw(&bytes, handed.as_ref().map(|handed| handed.0.as_fd()))).await
    }
}

#[cfg(test)]
impl<S: Wire> Sender<S> {
    /// For tests: say something no Chatty says.
    pub async fn send_as_it_is(&mut self, bytes: &[u8], handed: Handed) -> io::Result<()> {
        self.channel.async_io(Interest::WRITABLE, |channel| channel.send_raw(bytes, Some(handed.0.as_fd()))).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::wire::{FromLauncher, NetworkGets, MAX_BODY};
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn a_message_comes_whole_with_what_is_handed_over_and_the_end_is_seen() {
        let (a, b) = pair().unwrap();
        let (mut kept, given) = UnixStream::pair().unwrap();
        a.send(&NetworkGets::Tor { id: 3 }, Some(given.into())).unwrap();
        a.send(&NetworkGets::NoTor { id: 4, why: "gone".into() }, None).unwrap();
        let (message, handed) = b.receive::<NetworkGets>().unwrap().unwrap();
        assert_eq!(message, NetworkGets::Tor { id: 3 });
        kept.write_all(b"hi").unwrap();
        let mut heard = [0; 2];
        UnixStream::from(handed.unwrap().0).read_exact(&mut heard).unwrap();
        assert_eq!(&heard, b"hi");
        assert!(b.receive::<NetworkGets>().unwrap().unwrap().1.is_none());
        drop(a);
        assert!(b.receive::<NetworkGets>().unwrap().is_none());
    }

    #[test]
    fn what_no_part_of_chatty_sends_is_refused_and_nothing_handed_over_stays_open() {
        let (a, b) = pair().unwrap();
        let refused = |b: &Channel| assert_eq!(b.receive::<FromLauncher>().unwrap_err().kind(), io::ErrorKind::InvalidData);
        // Something handed over with a message that hands over nothing: whoever kept the other end sees it close.
        let (mut kept, given) = UnixStream::pair().unwrap();
        a.send_raw(&FromLauncher::Done.encode(), Some(given.as_fd())).unwrap();
        drop(given);
        refused(&b);
        assert_eq!(kept.read(&mut [0; 1]).unwrap(), 0);
        a.send_raw(b"nonsense", None).unwrap();
        refused(&b);
        // Longer than any message may be.
        let long = vec![1u8; HEADER + MAX_BODY + 1];
        // SAFETY: only sends from a buffer of ours.
        assert_eq!(unsafe { libc::send(a.0.as_raw_fd(), long.as_ptr().cast(), long.len(), 0) }, long.len() as isize);
        refused(&b);
        // And what should come with one that hands something over does not.
        assert!(a.send(&NetworkGets::Listener, None).is_err());
        a.send_raw(&NetworkGets::Listener.encode(), None).unwrap();
        assert!(b.receive::<NetworkGets>().is_err());
    }
}
