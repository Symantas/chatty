// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A link between two of Chatty's processes (Windows): whole messages, each with at most one thing handed over.
//!
//! It is a pipe with one other end, made before the process that gets it. Windows has nothing that carries a
//! handle through a pipe: whoever hands something over puts it into the other process first, and says its number
//! there. That takes a handle to the other process: the launcher has one to each that it contained, and the key
//! holder one to the network part. So of the two ends of a link, the first hands over and the second takes.
//! A number that comes the other way is refused: it could name anything that the key holder has open.
//!
//! What is handed over is a file, to the part that handles them, or else the end of a pipe. No program can put
//! a connection of Windows' own into the network part, so the launcher keeps those, and carries what they say ([`connection`], [`listener`]).
#![allow(unsafe_code)]

use std::fs::File;
use std::future::Future;
use std::io::{self, Error, ErrorKind};
use std::marker::PhantomData;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::NamedPipeClient;
use tokio::runtime::Runtime;
use tokio::sync::Semaphore;
use windows_sys::Win32::Storage::FileSystem::{FILE_WRITE_DATA, SYNCHRONIZE};
use zeroize::Zeroizing;

use super::wire::{Malformed, Wire, HEADER};
pub use super::{TRIES, TRY};
use crate::sandbox::windows::{far, given, hand_over, near, pipe, relay};
use crate::tor::Link;
use crate::winapi::{DuplicateHandle, GetCurrentProcess, Owned};

/// The longest message of the kind `M`.
const fn longest<M: Wire>() -> usize {
    HEADER + M::MAX
}
/// Before each: how long it is (four bytes), and the number of what is handed over (eight; 0 is nothing).
const BEFORE: usize = 12;
/// Why a part can't begin, at most (up to four bytes for each character).
const MOST_WORDS: usize = 4000;
/// Connections to your inbox that the launcher carries at once. The inbox itself has far fewer
/// (`server::Limits`): it closes what is too much, and then there is room again.
const MOST_VISITORS: usize = 512;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the links and what the launcher carries run on, whatever else a process does.
fn runtime() -> io::Result<&'static Runtime> {
    static RUNTIME: OnceLock<Option<Runtime>> = OnceLock::new();
    let start = || tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("chatty-links").enable_all().build().ok();
    RUNTIME.get_or_init(start).as_ref().ok_or_else(|| Error::other("the system refuses it threads for its links"))
}

/// Ours alone to close, in any thread.
fn ours(handle: Owned) -> io::Result<OwnedHandle> {
    if !handle.is_open() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let raw = handle.0;
    std::mem::forget(handle);
    // SAFETY: an open handle, given up by its owner just now.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// The other way round, for what expects that.
fn owned(handle: OwnedHandle) -> Owned {
    Owned(std::os::windows::io::IntoRawHandle::into_raw_handle(handle))
}

/// What one part hands over to another: a stream, or what takes connections.
#[derive(Debug)]
pub struct Handed(OwnedHandle);

impl From<File> for Handed {
    fn from(file: File) -> Handed {
        Handed(file.into())
    }
}

/// What takes connections.
pub enum Listens {
    Arriving(Arriving),
}

impl Handed {
    /// `file`, only to write into: not to read, nor to change anything else about it.
    pub fn to_write(file: &File) -> io::Result<Handed> {
        let mut copy = std::ptr::null_mut();
        // SAFETY: a weaker copy of a handle that is open for as long as `file` is borrowed.
        let copied = unsafe {
            let this = GetCurrentProcess();
            DuplicateHandle(this, file.as_raw_handle(), this, &mut copy, FILE_WRITE_DATA | SYNCHRONIZE, 0, 0)
        };
        match copied {
            0 => Err(Error::last_os_error()),
            _ => ours(Owned(copy)).map(Handed),
        }
    }

    /// As a file, which it was when the launcher opened it.
    pub fn file(self) -> File {
        self.0.into()
    }

    /// As a stream, for the runtime that this is called in.
    pub fn stream(self) -> io::Result<Link> {
        far(owned(self.0)).map(Link::Pipe)
    }

    /// As what takes connections.
    pub fn listener(self) -> io::Result<Listens> {
        let _within = runtime()?.enter();
        let (reading, writing) = open(self.0, None, true)?;
        Ok(Listens::Arriving(Arriving { reading: tokio::sync::Mutex::new(reading), _writing: writing }))
    }
}

/// The connections that the launcher takes for this process, one after another.
pub struct Arriving {
    reading: tokio::sync::Mutex<Reading>,
    /// Kept: when it closes, the launcher takes no more.
    _writing: Writing,
}

impl Arriving {
    /// The next one. None is lost if this is dropped while it waits.
    pub async fn accept(&self) -> io::Result<Link> {
        match self.reading.lock().await.next(0).await? {
            Some((_, Some(handed))) => handed.stream(),
            Some(_) => Err(Malformed.into()),
            None => Err(ErrorKind::BrokenPipe.into()),
        }
    }
}

/// A stream between two processes: this one's end, and the one to hand over.
pub fn stream() -> io::Result<(Link, Handed)> {
    let (near, far_end) = pipe()?;
    Ok((Link::Pipe(far(near)?), Handed(ours(far_end)?)))
}

/// Hand over a connection. This process keeps it, and carries what it says.
pub fn connection(stream: std::net::TcpStream) -> io::Result<Handed> {
    stream.set_nonblocking(true)?;
    let (near_end, far_end) = pipe()?;
    let runtime = runtime()?;
    let _within = runtime.enter();
    runtime.spawn(relay(tokio::net::TcpStream::from_std(stream)?, near(near_end)?));
    Ok(Handed(ours(far_end)?))
}

/// Hand over what takes connections, to the process at the other end of `to`. This one takes them for it.
pub fn listener(listener: std::net::TcpListener, to: &Channel) -> io::Result<Handed> {
    listener.set_nonblocking(true)?;
    let to = lock(&to.writing).to.clone().ok_or(ErrorKind::PermissionDenied)?;
    let (near_end, far_end) = pipe()?;
    let runtime = runtime()?;
    let _within = runtime.enter();
    let (reading, writing) = open(ours(near_end)?, Some(to), false)?;
    runtime.spawn(take_for(tokio::net::TcpListener::from_std(listener)?, reading, writing));
    Ok(Handed(ours(far_end)?))
}

/// Pass on whoever connects, until nobody has the other end of the pipe any more.
async fn take_for(listener: tokio::net::TcpListener, mut ends: Reading, mut to: Writing) {
    let room = Arc::new(Semaphore::new(MOST_VISITORS));
    while let Ok(place) = room.clone().acquire_owned().await {
        let accepted = tokio::select! {
            _ = ends.next(0) => return, // (it never says anything)
            accepted = listener.accept() => accepted,
        };
        let passed = accepted.and_then(|(stream, _)| {
            let _ = stream.set_nodelay(true);
            let (near_end, far_end) = pipe()?;
            let (near_end, far_end) = (near(near_end)?, Handed(ours(far_end)?));
            tokio::spawn(async move {
                relay(stream, near_end).await;
                drop(place);
            });
            Ok(far_end)
        });
        match passed {
            Ok(handed) => {
                if to.send(&[], Some(handed)).await.is_err() {
                    return;
                }
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await, // e.g. out of memory for pipes
        }
    }
}

// --- a link ------------------------------------------------------------------

/// The end of a link that is read.
struct Reading {
    pipe: ReadHalf<NamedPipeClient>,
    /// What came of messages that are not whole yet. When it needs more room, nothing of the old one is left behind.
    came: Zeroizing<Vec<u8>>,
    /// Whether the other end may hand things over.
    takes: bool,
}

/// The end that is written.
struct Writing {
    pipe: WriteHalf<NamedPipeClient>,
    /// The process at the other end, if this one may hand things over to it.
    to: Option<Arc<OwnedHandle>>,
}

/// Both, for the runtime that this is called in.
fn open(pipe: OwnedHandle, to: Option<Arc<OwnedHandle>>, takes: bool) -> io::Result<(Reading, Writing)> {
    let (reads, writes) = tokio::io::split(far(owned(pipe))?);
    Ok((Reading { pipe: reads, came: Zeroizing::default(), takes }, Writing { pipe: writes, to }))
}

/// Whether this is how Windows says that nobody has the other end of a pipe any more.
pub(crate) fn is_end(error: &Error) -> bool {
    const ERROR_PIPE_NOT_CONNECTED: i32 = 233;
    error.kind() == ErrorKind::BrokenPipe || error.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED)
}

type Message = (Zeroizing<Vec<u8>>, Option<Handed>);

impl Reading {
    /// The next message as it came, or None once the other end is gone. It has at most `longest` bytes. Nothing is
    /// lost if this is dropped while it waits.
    async fn next(&mut self, longest: usize) -> io::Result<Option<Message>> {
        if self.came.capacity() < BEFORE + longest {
            let mut room = Zeroizing::new(Vec::with_capacity(BEFORE + longest));
            room.extend_from_slice(&self.came);
            self.came = room;
        }
        loop {
            if let Some(message) = self.whole(longest)? {
                return Ok(Some(message));
            }
            // (there is room: what is here is less than the longest message)
            let more = match self.pipe.read_buf(&mut *self.came).await {
                Err(e) if is_end(&e) => 0,
                read => read?,
            };
            if more == 0 {
                return if self.came.is_empty() { Ok(None) } else { Err(ErrorKind::UnexpectedEof.into()) };
            }
        }
    }

    /// The first message of what came, if all of it is there.
    fn whole(&mut self, longest: usize) -> io::Result<Option<Message>> {
        let Some((before, rest)) = self.came.split_first_chunk::<BEFORE>() else { return Ok(None) };
        let [a, b, c, d, number @ ..] = *before;
        let (length, number) = (u32::from_le_bytes([a, b, c, d]) as usize, u64::from_le_bytes(number));
        if length > longest {
            return Err(Malformed.into());
        }
        let Some(message) = rest.get(..length) else { return Ok(None) };
        let message = Zeroizing::new(message.to_vec());
        self.came.drain(..BEFORE + length);
        let handed = match number {
            0 => None,
            _ if !self.takes => return Err(Malformed.into()),
            number => Some(Handed(ours(given(number))?)),
        };
        Ok(Some((message, handed)))
    }
}

impl Writing {
    async fn send(&mut self, message: &[u8], handed: Option<Handed>) -> io::Result<()> {
        let number = match (handed, &self.to) {
            (None, _) => 0,
            (Some(handed), Some(to)) => hand_over(to.as_raw_handle(), owned(handed.0))?,
            (Some(_), None) => return Err(Malformed.into()),
        };
        self.send_with(message, number).await
    }

    async fn send_with(&mut self, message: &[u8], number: u64) -> io::Result<()> {
        let mut all = Zeroizing::new(Vec::with_capacity(BEFORE + message.len()));
        all.extend_from_slice(&(message.len() as u32).to_le_bytes());
        all.extend_from_slice(&number.to_le_bytes());
        all.extend_from_slice(message);
        self.pipe.write_all(&all).await
    }
}

/// One end of a link, which waits for each message. It ends when nobody has the other end any more.
pub struct Channel {
    reading: Mutex<Reading>,
    writing: Mutex<Writing>,
    most: Mutex<Option<Duration>>,
}

/// The two ends of a new one, both in this process. The first may hand things over to the second.
pub fn pair() -> io::Result<(Channel, Channel)> {
    let (first, second) = pipe()?;
    // SAFETY: a handle that is always valid, to this process. It needs no closing, and closing it does nothing.
    let this = Owned(unsafe { GetCurrentProcess() });
    let this = crate::sandbox::windows::may_be_given(this.0)?;
    Ok((Channel::new(first, Some(this), false)?, Channel::new(second, None, true)?))
}

/// Wait for `doing`, but no longer than `most`. Also in a thread of some other runtime, which allows no `block_on`: a
/// file is saved there, and that waits for the disk in any case.
fn wait<T>(most: Option<Duration>, doing: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    struct Waiting(std::thread::Thread);
    impl std::task::Wake for Waiting {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let _within = runtime()?.enter();
    // (unconstrained: within a task of that other runtime, it would be told to let others go first, for ever)
    let mut doing = std::pin::pin!(tokio::task::unconstrained(async {
        match most {
            None => doing.await,
            Some(most) => tokio::time::timeout(most, doing).await.unwrap_or_else(|_| Err(ErrorKind::TimedOut.into())),
        }
    }));
    let waker = Arc::new(Waiting(std::thread::current())).into();
    let mut context = std::task::Context::from_waker(&waker);
    loop {
        if let std::task::Poll::Ready(done) = doing.as_mut().poll(&mut context) {
            return done;
        }
        std::thread::park();
    }
}

/// `message` as it goes over a link, if it is no longer than the other end takes.
fn written<M: Wire>(message: &M) -> io::Result<Zeroizing<Vec<u8>>> {
    let written = message.encode();
    match written.len() > longest::<M>() {
        true => Err(ErrorKind::InvalidInput.into()),
        false => Ok(written),
    }
}

impl Channel {
    /// The end `pipe` of a link. With `to`, things can be handed over to that process; with `takes`, it may do so.
    pub(crate) fn new(pipe: Owned, to: Option<Owned>, takes: bool) -> io::Result<Channel> {
        let to = to.map(ours).transpose()?.map(Arc::new);
        let _within = runtime()?.enter();
        let (reading, writing) = open(ours(pipe)?, to, takes)?;
        Ok(Channel { reading: Mutex::new(reading), writing: Mutex::new(writing), most: Mutex::new(None) })
    }

    /// Send a message. `handed` goes with it: it is for a message that [hands something over](Wire::hands_over).
    pub fn send<M: Wire>(&self, message: &M, handed: Option<Handed>) -> io::Result<()> {
        if message.hands_over() != handed.is_some() {
            return Err(Malformed.into());
        }
        let most = *lock(&self.most);
        let message = written(message)?;
        wait(most, lock(&self.writing).send(&message, handed))
    }

    /// Send a message that hands nothing over, and wait for as long as `goes_on` says. (Not [`Channel::send`] again and
    /// again: part of the message may be there already.)
    pub fn send_while<M: Wire>(&self, message: &M, goes_on: impl Fn() -> bool) -> io::Result<()> {
        if message.hands_over() {
            return Err(Malformed.into());
        }
        let (message, mut writing) = (written(message)?, lock(&self.writing));
        let mut sending = std::pin::pin!(writing.send(&message, None));
        loop {
            match wait(Some(TRY), sending.as_mut()) {
                Err(e) if e.kind() == ErrorKind::TimedOut && goes_on() => {}
                sent => return sent,
            }
        }
    }

    /// The next message, or None once the other end is gone.
    pub fn receive<M: Wire>(&self) -> io::Result<Option<(M, Option<Handed>)>> {
        let most = *lock(&self.most);
        understood(wait(most, lock(&self.reading).next(longest::<M>()))?)
    }

    /// Send a question, and wait for its answer, but not for longer than one that stands still gets. Counted, not
    /// timed: a computer that slept was not asked meanwhile. (See [`Channel::wait_at_most`], with [`TRY`].)
    pub fn ask<Q: Wire, A: Wire>(&self, question: &Q) -> io::Result<Option<A>> {
        self.ask_for(question, TRIES)
    }

    /// The same, where a true answer may take `tries` times [`TRY`].
    pub fn ask_for<Q: Wire, A: Wire>(&self, question: &Q, tries: u32) -> io::Result<Option<A>> {
        self.send(question, None)?;
        let mut tried = 1;
        loop {
            match self.receive() {
                Err(e) if e.kind() == ErrorKind::TimedOut && tried < tries => tried += 1,
                answer => return answer.map(|answer| answer.map(|(answer, _)| answer)),
            }
        }
    }

    /// From now on, a message that does not come, or can't go, within this time is an error.
    pub fn wait_at_most(&self, time: Duration) -> io::Result<()> {
        *lock(&self.most) = Some(time);
        Ok(())
    }

    /// Say whether this process can begin, before anything else: nothing, or why not.
    pub(crate) fn say_ready(&self, ready: &Result<(), String>) -> io::Result<()> {
        let why = ready.as_ref().err().map(|why| crate::protocol::printable(why, 1000)).unwrap_or_default();
        wait(None, lock(&self.writing).send(why.as_bytes(), None))
    }

    /// Wait for that. An error: it can't, or says nothing within `time`.
    pub(crate) fn hear_ready(&self, time: Duration) -> Result<(), String> {
        match wait(Some(time), lock(&self.reading).next(MOST_WORDS)) {
            Ok(Some((said, None))) if said.is_empty() => Ok(()),
            Ok(Some((said, _))) => Err(crate::protocol::printable(&String::from_utf8_lossy(&said), 1000)),
            Ok(None) => Err("it ended as it started".into()),
            Err(e) => Err(format!("it does not answer: {e}")),
        }
    }
}

fn understood<M: Wire>(came: Option<Message>) -> io::Result<Option<(M, Option<Handed>)>> {
    let Some((message, handed)) = came else { return Ok(None) };
    let message = M::decode(&message)?;
    if message.hands_over() != handed.is_some() {
        return Err(Malformed.into());
    }
    Ok(Some((message, handed)))
}

impl From<Malformed> for Error {
    fn from(why: Malformed) -> Error {
        Error::new(ErrorKind::InvalidData, why)
    }
}

/// The two halves of a [`Channel`] in a runtime: it reads messages of the type `R`, and sends those of the type `S`.
pub fn split<R: Wire, S: Wire>(channel: Channel) -> io::Result<(Receiver<R>, Sender<S>)> {
    let reading = channel.reading.into_inner().unwrap_or_else(|e| e.into_inner());
    let writing = channel.writing.into_inner().unwrap_or_else(|e| e.into_inner());
    Ok((Receiver { reading, reads: PhantomData }, Sender { writing, sends: PhantomData }))
}

pub struct Receiver<R> {
    reading: Reading,
    reads: PhantomData<fn() -> R>,
}

impl<R: Wire> Receiver<R> {
    /// The next message, or None once the other end is gone. Nothing is lost if this is dropped while it waits.
    pub async fn receive(&mut self) -> io::Result<Option<(R, Option<Handed>)>> {
        understood(self.reading.next(longest::<R>()).await?)
    }
}

pub struct Sender<S> {
    writing: Writing,
    sends: PhantomData<fn(S)>,
}

impl<S: Wire> Sender<S> {
    pub async fn send(&mut self, message: &S, handed: Option<Handed>) -> io::Result<()> {
        if message.hands_over() != handed.is_some() {
            return Err(Malformed.into());
        }
        self.writing.send(&written(message)?, handed).await
    }
}

#[cfg(test)]
impl<S: Wire> Sender<S> {
    /// For tests: say something no Chatty says, with the number of something that the other end may have.
    pub async fn send_as_it_is(&mut self, bytes: &[u8], handed: Handed) -> io::Result<()> {
        self.writing.send_with(bytes, handed.0.as_raw_handle() as usize as u64).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::wire::{ClipboardAsks, FromLauncher, NetworkGets};
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn a_message_comes_whole_with_what_is_handed_over_and_the_end_is_seen() {
        let (a, b) = pair().unwrap();
        let runtime = runtime().unwrap();
        let (mut kept, given) = runtime.block_on(async { stream() }).unwrap();
        a.send(&NetworkGets::Tor { id: 3 }, Some(given)).unwrap();
        a.send(&NetworkGets::NoTor { id: 4, why: "gone".into() }, None).unwrap();
        let (message, handed) = b.receive::<NetworkGets>().unwrap().unwrap();
        assert_eq!(message, NetworkGets::Tor { id: 3 });
        runtime.block_on(async {
            let mut taken = handed.unwrap().stream().unwrap();
            kept.write_all(b"hi").await.unwrap();
            let mut heard = [0; 2];
            taken.read_exact(&mut heard).await.unwrap();
            assert_eq!(&heard, b"hi");
            // Its end is an end, as of any other stream, after all that was said before.
            taken.write_all(b"bye").await.unwrap();
            drop(taken);
            let mut rest = String::new();
            kept.read_to_string(&mut rest).await.unwrap();
            assert_eq!(rest, "bye");
        });
        assert!(b.receive::<NetworkGets>().unwrap().unwrap().1.is_none());
        drop(a);
        assert!(b.receive::<NetworkGets>().unwrap().is_none());
    }

    #[test]
    fn what_no_part_of_chatty_sends_is_refused_and_nothing_handed_over_stays_open() {
        let (a, b) = pair().unwrap();
        let refused = |b: &Channel| assert_eq!(b.receive::<FromLauncher>().unwrap_err().kind(), ErrorKind::InvalidData);
        // Something handed over with a message that hands over nothing: whoever kept the other end sees it close.
        let (mut kept, given) = runtime().unwrap().block_on(async { stream() }).unwrap();
        wait(None, lock(&a.writing).send(&FromLauncher::Done.encode(), Some(given))).unwrap();
        refused(&b);
        assert_eq!(wait(Some(Duration::from_secs(10)), async { kept.read(&mut [0; 1]).await }).unwrap(), 0);
        wait(None, lock(&a.writing).send(b"nonsense", None)).unwrap();
        refused(&b);
        // And what should come with one that hands something over does not.
        assert!(a.send(&NetworkGets::Listener, None).is_err());
        wait(None, lock(&a.writing).send(&NetworkGets::Listener.encode(), None)).unwrap();
        assert!(b.receive::<NetworkGets>().is_err());
        // Longer than any message may be.
        let long = ClipboardAsks::Copy(Zeroizing::new("x".repeat(longest::<ClipboardAsks>())));
        assert_eq!(a.send(&long, None).unwrap_err().kind(), ErrorKind::InvalidInput);
        wait(None, lock(&a.writing).pipe.write_all(&[0xff; BEFORE])).unwrap();
        refused(&b);
    }

    /// The network part names a handle of the key holder's, which must not be taken for one handed over: it would be
    /// used and closed.
    #[test]
    fn who_only_takes_can_hand_nothing_over() {
        let (a, b) = pair().unwrap();
        let mut file = tempfile::tempfile().unwrap();
        let number = file.as_raw_handle() as usize as u64;
        wait(None, lock(&b.writing).send_with(&NetworkGets::Listener.encode(), number)).unwrap();
        assert_eq!(a.receive::<NetworkGets>().unwrap_err().kind(), ErrorKind::InvalidData);
        file.write_all(b"still open").unwrap();
        let (_kept, given) = runtime().unwrap().block_on(async { stream() }).unwrap();
        assert!(b.send(&NetworkGets::Listener, Some(given)).is_err());
    }

    #[test]
    fn who_arrives_is_passed_on_until_nobody_takes_them() {
        let (a, b) = pair().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let place = port.local_addr().unwrap();
        a.send(&NetworkGets::Listener, Some(listener(port, &a).unwrap())).unwrap();
        let Listens::Arriving(arriving) = b.receive::<NetworkGets>().unwrap().unwrap().1.unwrap().listener().unwrap();
        for text in ["first", "second"] {
            let mut visitor = std::net::TcpStream::connect(place).unwrap();
            visitor.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            visitor.write_all(text.as_bytes()).unwrap();
            wait(Some(Duration::from_secs(10)), async {
                let mut link = arriving.accept().await?;
                let mut heard = vec![0; text.len()];
                link.read_exact(&mut heard).await?;
                assert_eq!(heard, text.as_bytes());
                link.write_all(b"bye").await
            })
            .unwrap();
            // (the link was dropped: they hear what was said, and then the end)
            let mut heard = String::new();
            visitor.read_to_string(&mut heard).unwrap();
            assert_eq!(heard, "bye");
        }
        drop(arriving);
        let since = std::time::Instant::now();
        while std::net::TcpStream::connect_timeout(&place, Duration::from_millis(300)).is_ok() {
            assert!(since.elapsed() < Duration::from_secs(10), "the port stays open");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// As files go: questions and long answers, one after another.
    #[test]
    fn long_answers_come_one_after_another() {
        use super::super::wire::{FromFiles, ToFiles, PIECE};
        let (a, b) = pair().unwrap();
        a.wait_at_most(Duration::from_secs(10)).unwrap();
        let answers = std::thread::spawn(move || {
            while let Some((ToFiles::Read { id, .. }, None)) = b.receive().unwrap() {
                b.send(&FromFiles::Data(vec![id as u8; PIECE]), None).unwrap();
            }
        });
        for id in 0..500 {
            a.send(&ToFiles::Read { id, offset: 0, length: PIECE as u32 }, None).unwrap();
            let (answer, _) = a.receive::<FromFiles>().unwrap_or_else(|e| panic!("answer {id}: {e}")).unwrap();
            assert!(answer == FromFiles::Data(vec![id as u8; PIECE]));
        }
        drop(a);
        answers.join().unwrap();
    }
}
