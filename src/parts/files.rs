// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The part that handles files: it reads the ones that you send, cleans your photos, and writes the ones that
//! you get. Photos are the most involved thing that Chatty reads, and may come from a stranger, so this
//! process has none of your keys. And how the key holder uses it ([`Files`]).
//!
//! It can open nothing but the folder for received files. A file to send it gets open, from the launcher.
//!
//! On Windows it can open nothing at all: a received file it gets open, too, only to write into. The launcher makes it,
//! and gives it its name ([`keep`]), and sees nothing of what is in it.

use std::cell::Cell;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::mpsc;

use super::channel::{self, Channel};
use super::launcher::Launcher;
use super::wire::{Checks, Confirmed, FileToSend, FromFiles, Id, ToFiles, PIECE};
use super::{Over, FILES_ENDED, FILES_SILENT};
use crate::files::{
    is_name_for, look_at, read_file_at, FileError, Look, NotSaved, OutgoingFile, Prepares, ReadsAt, Saves, SavesHere, MAX_FILE_SIZE,
    TOO_SLOW, TRANSFER_TIMEOUT,
};
use crate::sandbox::Allowed;

/// Files that you send at once, at most.
const MOST_OPEN: usize = 256;
/// Files that you said yes to in the window, and that the chat has not taken yet. More of them wait in the link.
const MOST_CHOSEN: usize = 16;

/// So many links does it have with the key holder. The last, on Windows, leads to the launcher (see [`keep`]).
pub const LINKS: usize = if cfg!(windows) { 4 } else { 3 };

/// The system's number for a file that can't be read, where there is no better one (EIO, ERROR_READ_FAULT).
const UNREADABLE: i32 = if cfg!(windows) { 30 } else { 5 };

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

// --- the key holder's side ----------------------------------------------------------------

/// How often a question waits for its answer, each time for [`channel::TRY`], before only what it is about has
/// failed. A disk may be slow.
pub(super) const SLOW: u32 = 15;
/// And how often without any answer at all, before the chat ends: it says that it lives, but does nothing.
const STUCK: u32 = 2 * SLOW;

/// Why there is no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoAnswer {
    TooSlow,
    /// The chat is over.
    Over,
}

/// One of the links to it, for one question at a time.
struct Link {
    line: Mutex<Line>,
    over: Over,
    /// Who has the files open that are begun over this one, if that is another.
    writes: Option<Arc<Link>>,
}

struct Line {
    channel: Channel,
    /// Answers still to come that nobody waits for any more. They come before the next one.
    owed: u32,
    /// How often nothing came since the last answer.
    silent: u32,
}

impl Link {
    fn new(channel: Channel, over: &Over) -> io::Result<Link> {
        channel.wait_at_most(channel::TRY)?;
        Ok(Link { line: Mutex::new(Line { channel, owed: 0, silent: 0 }), over: over.clone(), writes: None })
    }

    /// Ask, and wait for the answer, but not for ever.
    fn ask(&self, what: &ToFiles) -> Result<FromFiles, NoAnswer> {
        off_the_runtime(|| {
            let mut line = lock(&self.line);
            let mut waited = 0;
            // (Only what was asked before counts, or answers to this could go on for ever.)
            for _ in 0..line.owed {
                // A file that was begun too late is nobody's: it would keep its space until the chat ends.
                if let FromFiles::Begun { id, .. } = self.hear(&mut line, &mut waited)? {
                    if let Some(writes) = &self.writes {
                        writes.tell(&ToFiles::Close { id });
                    }
                    self.send(&mut line, &ToFiles::Discard { id })?;
                }
            }
            while line.owed > 0 {
                self.hear(&mut line, &mut waited)?;
            }
            self.send(&mut line, what)?;
            self.hear(&mut line, &mut waited)
        })
    }

    /// Ask for what has no answer that matters, and don't wait for it.
    fn tell(&self, what: &ToFiles) {
        off_the_runtime(|| {
            let _ = self.send(&mut lock(&self.line), what);
        });
    }

    fn send(&self, line: &mut Line, what: &ToFiles) -> Result<(), NoAnswer> {
        if self.over.is_over() {
            return Err(NoAnswer::Over);
        }
        let tried = Cell::new(1);
        let goes_on = || !self.over.is_over() && tried.replace(tried.get() + 1) < SLOW;
        match line.channel.send_while(what, goes_on) {
            Ok(()) => {
                line.owed += 1;
                Ok(())
            }
            // (There is room for a question. If it stays full, nobody reads there, and part of this one may be in it:
            // nothing can follow that.)
            Err(e) => Err(self.end(if is_late(&e) { FILES_SILENT } else { FILES_ENDED })),
        }
    }

    /// The next answer.
    fn hear(&self, line: &mut Line, waited: &mut u32) -> Result<FromFiles, NoAnswer> {
        while !self.over.is_over() {
            match line.channel.receive() {
                Ok(Some((answer, _))) => {
                    (line.owed, line.silent) = (line.owed.saturating_sub(1), 0);
                    return Ok(answer);
                }
                Err(e) if is_late(&e) => {
                    (line.silent, *waited) = (line.silent + 1, *waited + 1);
                    if line.silent >= STUCK {
                        return Err(self.end(FILES_SILENT));
                    }
                    if *waited >= SLOW {
                        return Err(NoAnswer::TooSlow);
                    }
                }
                _ => return Err(self.end(FILES_ENDED)),
            }
        }
        Err(NoAnswer::Over)
    }

    fn end(&self, why: &'static str) -> NoAnswer {
        self.over.because(why);
        NoAnswer::Over
    }
}

/// Whether this is only that nothing came, or went, in time. (Windows has another word for it.)
pub(super) fn is_late(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// Do what may wait. If this is one of the runtime's threads, another takes over its other work meanwhile, so that
/// the window goes on: it has to be covered, locked or erased at any time.
fn off_the_runtime<T>(wait: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(runtime) if runtime.runtime_flavor() == RuntimeFlavor::MultiThread => tokio::task::block_in_place(wait),
        _ => wait(),
    }
}

/// A file that you said yes to in Chatty's own window.
pub struct Chosen {
    /// The number of the chat that the window named, from [`FilesTo`](crate::surface::FilesTo). The window part says so, so there
    /// may be no such chat.
    pub chat: u32,
    pub file: Result<OutgoingFile, FileError>,
    /// It can't be cleaned, and you said yes to that.
    pub as_is: bool,
}

/// The part that handles files, as the key holder uses it.
pub struct Files {
    /// Received ones go over a link of their own, so that they don't wait for a photo to be cleaned.
    receiving: Arc<Link>,
    sending: Arc<Link>,
    /// To the launcher, which makes and names them there.
    #[cfg(windows)]
    keeping: Link,
    launcher: Arc<Launcher>,
    downloads: PathBuf,
    next: AtomicU32,
}

impl Files {
    /// Tell it where received files go. From then on it can reach nothing else.
    pub fn start(links: [Channel; LINKS], launcher: Arc<Launcher>, home: &Path, downloads: &Path, over: Over) -> Result<Files, String> {
        let link = |channel| Link::new(channel, &over).map_err(|e| e.to_string());
        #[cfg(not(windows))]
        let [receiving, sending, alive] = links;
        #[cfg(windows)]
        let [receiving, sending, alive, keeping] = links;
        let (receiving, sending) = (Arc::new(link(receiving)?), link(sending)?);
        #[cfg(windows)]
        let keeping = Link { writes: Some(receiving.clone()), ..link(keeping)? };
        #[cfg(windows)]
        let first = &keeping;
        #[cfg(not(windows))]
        let first = &receiving;
        let absolute = |path: &Path| std::path::absolute(path).map_err(|e| e.to_string());
        let (home, downloads) = (absolute(home)?, absolute(downloads)?);
        match first.ask(&ToFiles::Folders { home, downloads: downloads.clone() }) {
            Ok(FromFiles::Done) => {}
            Ok(FromFiles::Refused { why }) => return Err(why),
            Err(NoAnswer::TooSlow) => return Err(TOO_SLOW.into()),
            _ => return Err(FILES_ENDED.into()),
        }
        alive.wait_at_most(channel::TRY).map_err(|e| e.to_string())?;
        over.watch("asks-files", FILES_SILENT, move || matches!(alive.ask(&ToFiles::Alive), Ok(Some(FromFiles::Done))))?;
        Ok(Files {
            receiving,
            sending: Arc::new(sending),
            #[cfg(windows)]
            keeping,
            launcher,
            downloads,
            next: AtomicU32::new(0),
        })
    }

    /// The files that you say yes to in Chatty's own window, ready to be sent. Once, and None without such a window.
    pub fn chosen(&self) -> Option<mpsc::Receiver<Chosen>> {
        let confirmed = self.launcher.take_confirmed()?;
        let (tell, chosen) = mpsc::channel(MOST_CHOSEN);
        let sending = self.sending.clone();
        let hears = move || {
            while let Ok(Some((Confirmed { id, chat, name, size, look }, _))) = confirmed.receive() {
                let as_is = !matches!(look, Look::Cleaned(..));
                // (from here on, it is closed once nobody has it)
                let file = Arc::new(Sent { link: sending.clone(), id });
                let file = OutgoingFile::from_elsewhere(Path::new(&name), size, MAX_FILE_SIZE, as_is, || Ok(look), file);
                if tell.blocking_send(Chosen { chat, file, as_is }).is_err() {
                    return;
                }
            }
        };
        // (without a thread nobody takes any: the chat hears that at once, as when the launcher has ended)
        let _ = std::thread::Builder::new().name("hears-of-files".into()).spawn(hears);
        Some(chosen)
    }

    /// Who makes and names received files.
    fn keeps(&self) -> &Link {
        #[cfg(windows)]
        return &self.keeping;
        #[cfg(not(windows))]
        &self.receiving
    }
}

fn asked_to_save(link: &Link, what: &ToFiles) -> Result<FromFiles, NotSaved> {
    match link.ask(what) {
        Ok(FromFiles::NotSaved(why)) => Err(why),
        Ok(answer) => Ok(answer),
        Err(NoAnswer::TooSlow) => Err(NotSaved::TooSlow),
        Err(NoAnswer::Over) => Err(NotSaved::NoSuch),
    }
}

impl Saves for Files {
    fn begin(&self, sender: &str, size: u64, spare: u64) -> Result<(u32, bool), NotSaved> {
        match asked_to_save(self.keeps(), &ToFiles::Begin { sender: sender.into(), size, spare })? {
            FromFiles::Begun { id, set_aside } => Ok((id, set_aside)),
            _ => Err(NotSaved::NoSuch),
        }
    }

    fn write(&self, id: u32, data: &[u8]) -> Result<(), NotSaved> {
        for piece in data.chunks(PIECE) {
            asked_to_save(&self.receiving, &ToFiles::Write { id, data: piece.to_vec() })?;
        }
        Ok(())
    }

    fn finish(&self, id: u32, sender: &str, name: &str) -> Result<PathBuf, NotSaved> {
        // The part that wrote it is to do so no more, before it gets its name. (Elsewhere the same part names it.)
        #[cfg(windows)]
        asked_to_save(&self.receiving, &ToFiles::Close { id })?;
        match asked_to_save(self.keeps(), &ToFiles::Finish { id, sender: sender.into(), name: name.into() })? {
            // (you are shown it, so it says nothing but what it was told)
            FromFiles::Saved { name: saved } if is_name_for(&saved, name) => Ok(self.folder(sender).join(saved)),
            _ => Err(NotSaved::NoSuch),
        }
    }

    fn discard(&self, id: u32) {
        // (The part that writes it closes it, where another made it. Neither is waited for: it may be what hangs.)
        #[cfg(windows)]
        self.receiving.tell(&ToFiles::Close { id });
        self.keeps().tell(&ToFiles::Discard { id });
    }

    fn folder(&self, sender: &str) -> PathBuf {
        self.downloads.join(sender)
    }
}

/// A file that is being sent, in the other part. That closes it once this is dropped.
struct Sent {
    link: Arc<Link>,
    id: Id,
}

impl Sent {
    fn ask(&self, what: &ToFiles) -> io::Result<FromFiles> {
        match self.link.ask(what) {
            Ok(FromFiles::NotRead(number)) => Err(io::Error::from_raw_os_error(number)),
            Ok(answer) => Ok(answer),
            Err(NoAnswer::TooSlow) => Err(io::Error::other(TOO_SLOW)),
            Err(NoAnswer::Over) => Err(io::Error::other(FILES_ENDED)),
        }
    }
}

impl Drop for Sent {
    fn drop(&mut self) {
        self.link.tell(&ToFiles::Close { id: self.id });
    }
}

impl ReadsAt for Sent {
    fn read_at(&self, data: &mut [u8], offset: u64) -> io::Result<usize> {
        let length = data.len().min(PIECE);
        match self.ask(&ToFiles::Read { id: self.id, offset, length: length as u32 })? {
            FromFiles::Data(read) if read.len() <= length => {
                data[..read.len()].copy_from_slice(&read);
                Ok(read.len())
            }
            _ => Err(ErrorKind::InvalidData.into()),
        }
    }
}

impl Prepares for Files {
    fn for_sending(&self, path: &Path, max_size: u64, insist: bool) -> Result<OutgoingFile, FileError> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let size = self.launcher.open_to_send(id, path).map_err(FileError)?;
        let file = Arc::new(Sent { link: self.sending.clone(), id });
        let look = || match file.ask(&ToFiles::Look { id })? {
            FromFiles::Seen(Look::Cleaned(_, 0)) => Ok(Look::Unreadable),
            FromFiles::Seen(look) => Ok(look),
            _ => Err(ErrorKind::InvalidData.into()),
        };
        OutgoingFile::from_elsewhere(path, size, max_size, insist, look, file.clone())
    }
}

// --- the part itself ----------------------------------------------------------------------

/// Before anything else: which folder it may reach. `enter` limits it to that. False: the key holder is gone.
pub fn begin(receiving: &Channel, enter: impl FnOnce(&Allowed) -> Result<(), String>) -> Result<Option<PathBuf>, String> {
    let (home, downloads) = match receiving.receive() {
        Ok(Some((ToFiles::Folders { home, downloads }, _))) => (home, downloads),
        Ok(None) => return Ok(None),
        _ => return Err("nobody said where received files go".into()),
    };
    let made = crate::keystore::make_private_dir(&downloads).map_err(|e| format!("{} can't be made: {e}", downloads.display()));
    let entered = made.and_then(|()| enter(&Allowed { home: Some(home), downloads: Some(downloads.clone()) }));
    let answer = entered.as_ref().map_or_else(|why| FromFiles::Refused { why: why.clone() }, |()| FromFiles::Done);
    receiving.send(&answer, None).map_err(|e| e.to_string())?;
    entered.map(|()| Some(downloads))
}

/// What the launcher does for received files on Windows, for the key holder at the other end of `asked`. Each file that is
/// begun goes to the part that handles them, by `gives`.
#[cfg(windows)]
pub(super) fn keep(asked: &Channel, gives: &Channel) -> io::Result<()> {
    let Some(downloads) = begin(asked, |_| Ok(())).map_err(io::Error::other)? else { return Ok(()) };
    let saves = SavesHere::new(downloads, TRANSFER_TIMEOUT);
    let give = |id| gives.send(&FileToSend { id }, Some(saves.to_write(id)?));
    while answer(asked, |asked| match asked {
        ToFiles::Write { .. } => None, // (what is in it is not for this process)
        asked => Some(match save(asked, &saves)? {
            FromFiles::Begun { id, set_aside } => match give(id) {
                Ok(()) => FromFiles::Begun { id, set_aside },
                Err(e) => {
                    saves.discard(id);
                    FromFiles::NotSaved(e.into())
                }
            },
            answer => answer,
        }),
    })? {}
    Ok(())
}

/// Be the part that handles files, until the key holder is gone. The files to send come from the `launcher`; the received
/// ones go into `downloads`, or on Windows into what comes over the link `begun`. With a window of Chatty's own, the files to
/// send come over `checks` alone: see [`Checks`](super::wire::Checks).
pub fn run(
    [receiving, sending, alive]: [Channel; 3],
    launcher: Channel,
    #[cfg(not(windows))] downloads: PathBuf,
    #[cfg(windows)] begun: Channel,
    checks: Option<Channel>,
) -> io::Result<()> {
    let thread = |name: &str| std::thread::Builder::new().name(name.into());
    thread("alive").spawn(move || while let Ok(true) = answer(&alive, |asked| (asked == ToFiles::Alive).then_some(FromFiles::Done)) {})?;
    let open = Given::default();
    let launcher = match checks {
        Some(checks) => {
            let given = open.clone();
            thread("checks").spawn(move || check(&checks, &given))?;
            None
        }
        None => Some(launcher),
    };
    let sends = thread("sends").spawn(move || {
        let files = Sending { launcher, open };
        while answer(&sending, |asked| files.answer(asked))? {}
        Ok::<_, io::Error>(())
    })?;
    #[cfg(not(windows))]
    {
        let saves = SavesHere::new(downloads, TRANSFER_TIMEOUT);
        while answer(&receiving, |asked| save(asked, &saves))? {}
    }
    #[cfg(windows)]
    {
        let mut files = Writing { launcher: begun, open: HashMap::new(), next: 0 };
        while answer(&receiving, |asked| files.answer(asked))? {}
    }
    sends.join().unwrap_or_else(|_| Err(io::Error::other("it did not end as it should")))
}

/// Answer one question. False: the key holder is gone.
fn answer(channel: &Channel, answer: impl FnOnce(ToFiles) -> Option<FromFiles>) -> io::Result<bool> {
    let Some((asked, _)) = channel.receive()? else { return Ok(false) };
    let answer = answer(asked).ok_or(ErrorKind::InvalidData)?;
    match channel.send(&answer, None) {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(false),
        sent => sent.map(|()| true),
    }
}

/// The files that you get, by the numbers that the launcher gave them, one after another.
#[cfg(windows)]
struct Writing {
    launcher: Channel,
    open: HashMap<Id, File>,
    /// The first number that was not asked for yet.
    next: Id,
}

#[cfg(windows)]
impl Writing {
    /// None: it is not for this link.
    fn answer(&mut self, asked: ToFiles) -> Option<FromFiles> {
        let (ToFiles::Write { id, .. } | ToFiles::Close { id }) = asked else { return None };
        // (one that was closed before does not come again)
        if id >= self.next {
            fetch(id, &self.launcher, &mut self.open, |file| file)?;
            self.next = id.saturating_add(1);
        }
        let written = match (asked, self.open.get_mut(&id)) {
            (ToFiles::Write { data, .. }, Some(file)) => io::Write::write_all(file, &data).map_err(NotSaved::from),
            (ToFiles::Write { .. }, None) => Err(NotSaved::NoSuch),
            _ => {
                self.open.remove(&id);
                Ok(())
            }
        };
        Some(written.map_or_else(FromFiles::NotSaved, |()| FromFiles::Done))
    }
}

/// Take file `id` from the launcher, which gave it before the key holder asked here.
fn fetch<T>(id: Id, launcher: &Channel, open: &mut HashMap<Id, T>, open_as: impl Fn(File) -> T) -> Option<()> {
    while !open.contains_key(&id) {
        let (FileToSend { id }, file) = launcher.receive().ok()??;
        if open.len() >= MOST_OPEN {
            return None;
        }
        open.insert(id, open_as(file?.file()));
    }
    Some(())
}

/// None: it is not for this link.
fn save(asked: ToFiles, saves: &SavesHere) -> Option<FromFiles> {
    let saved = match asked {
        ToFiles::Begin { sender, size, spare } => {
            saves.begin(&sender, size, spare).map(|(id, set_aside)| FromFiles::Begun { id, set_aside })
        }
        ToFiles::Write { id, data } => saves.write(id, &data).map(|()| FromFiles::Done),
        ToFiles::Finish { id, sender, name } => saves.finish(id, &sender, &name).and_then(|path| {
            let name = path.file_name().and_then(|name| name.to_str()).ok_or(NotSaved::NoSuch)?;
            Ok(FromFiles::Saved { name: name.to_owned() })
        }),
        ToFiles::Discard { id } => {
            saves.discard(id);
            Ok(FromFiles::Done)
        }
        _ => return None,
    };
    Some(saved.unwrap_or_else(FromFiles::NotSaved))
}

/// A file that you send: open, or, if it is a photo, cleaned.
enum Open {
    File(File),
    Photo(Vec<u8>),
}

impl Open {
    fn read_at(&self, data: &mut [u8], offset: u64) -> io::Result<usize> {
        match self {
            Open::File(file) => read_file_at(file, data, offset),
            Open::Photo(photo) => {
                let from = usize::try_from(offset).ok().and_then(|offset| photo.get(offset..)).unwrap_or_default();
                let count = from.len().min(data.len());
                data[..count].copy_from_slice(&from[..count]);
                Ok(count)
            }
        }
    }
}

/// All that the key holder can read, by the numbers that its questions have.
type Given = Arc<Mutex<HashMap<Id, Arc<Open>>>>;

/// What it says of a file that can't be read, or that is not there for who asks.
fn not_read(e: &io::Error) -> FromFiles {
    FromFiles::NotRead(e.raw_os_error().unwrap_or(UNREADABLE))
}

/// Look at the files that you pick or drop in Chatty's own window, as the launcher asks, until it is gone. The one that you
/// are asked about is only here. Your yes puts it where the key holder can read it.
fn check(checks: &Channel, given: &Given) {
    let mut in_question: Option<(Id, Open)> = None;
    while let Ok(Some((asked, file))) = checks.receive() {
        let answer = match (asked, file) {
            (Checks::Look { id }, Some(file)) => {
                in_question = None;
                let file = file.file();
                match file.metadata().and_then(|info| look_at(&file, info.len())) {
                    Ok((look, photo)) => {
                        in_question = Some((id, photo.map_or(Open::File(file), Open::Photo)));
                        FromFiles::Seen(look)
                    }
                    Err(e) => not_read(&e),
                }
            }
            (Checks::Give { id }, _) => {
                let mut given = lock(given);
                match in_question.take_if(|(asked, _)| *asked == id) {
                    Some((_, file)) if given.len() < MOST_OPEN => {
                        given.insert(id, Arc::new(file));
                        FromFiles::Done
                    }
                    _ => FromFiles::NotRead(UNREADABLE),
                }
            }
            // (also one that was given, but too late for the launcher to say so)
            (Checks::Close { id }, _) => {
                in_question.take_if(|(asked, _)| *asked == id);
                lock(given).remove(&id);
                FromFiles::Done
            }
            (Checks::Look { .. }, None) => return, // (no link lets that through)
        };
        if checks.send(&answer, None).is_err() {
            return;
        }
    }
}

/// The files that you send, as the key holder asks for them.
struct Sending {
    /// Who opens the ones that the key holder names. None: they come from the window, and only your yes brings one here
    /// ([`check`]). So one that is not here is never waited for.
    launcher: Option<Channel>,
    open: Given,
}

impl Sending {
    fn fetch(&self, id: Id) -> Option<()> {
        let Some(launcher) = &self.launcher else { return Some(()) };
        fetch(id, launcher, &mut lock(&self.open), |file| Arc::new(Open::File(file)))
    }

    fn file(&self, id: Id) -> Option<Arc<Open>> {
        lock(&self.open).get(&id).cloned()
    }

    /// None: it is not for this link.
    fn answer(&self, asked: ToFiles) -> Option<FromFiles> {
        let with_window = self.launcher.is_none();
        let done = match asked {
            // (what comes from the window was looked at already)
            ToFiles::Look { .. } if with_window => return Some(FromFiles::NotRead(UNREADABLE)),
            ToFiles::Look { id } => {
                self.fetch(id)?;
                let open = self.file(id)?;
                let Open::File(file) = &*open else { return None };
                file.metadata().and_then(|info| look_at(file, info.len())).map(|(look, photo)| {
                    if let Some(photo) = photo {
                        lock(&self.open).insert(id, Arc::new(Open::Photo(photo)));
                    }
                    FromFiles::Seen(look)
                })
            }
            ToFiles::Read { id, offset, length } => {
                let Some(open) = self.file(id) else { return with_window.then_some(FromFiles::NotRead(UNREADABLE)) };
                let mut data = vec![0; (length as usize).min(PIECE)];
                open.read_at(&mut data, offset).map(|count| {
                    data.truncate(count);
                    FromFiles::Data(data)
                })
            }
            ToFiles::Close { id } => {
                self.fetch(id)?;
                lock(&self.open).remove(&id);
                Ok(FromFiles::Done)
            }
            _ => return None,
        };
        Some(done.unwrap_or_else(|e| not_read(&e)))
    }
}

#[cfg(test)]
mod tests {
    use super::super::launcher::{lanes, Dialogs, OfWindow, Pids, Serving};
    use super::super::wire::{FromLauncher, NetworkGets, StartSays, ToLauncher, WindowAsks, WindowGets};
    use super::*;
    use crate::clean::tests::jpeg_photo;
    use crate::files::human_size;

    /// The key holder's side, with the other two as they are (but not limited: this is one process).
    fn parts(dir: &Path) -> (Files, Over) {
        parts_beside(dir, None)
    }

    /// The same with Chatty's own window, if there is one, and the other end of what its files are looked at over.
    fn parts_beside(dir: &Path, window: Option<(OfWindow, Channel)>) -> (Files, Over) {
        let (window, checks) = window.unzip();
        let has_window = window.is_some();
        let (key_holder, launcher) = lanes().unwrap();
        let (to_network, _) = channel::pair().unwrap();
        let (gives, given) = channel::pair().unwrap();
        let _serving = Serving::beside(key_holder, to_network, Some(gives), Pids::default(), window).unwrap();
        let [(a, x), (b, y), (c, z)] = std::array::from_fn(|_| channel::pair().unwrap());
        #[cfg(not(windows))]
        let links = {
            std::thread::spawn(move || {
                let folder = begin(&x, |_| Ok(())).unwrap().unwrap();
                run([x, y, z], given, folder, checks).unwrap();
            });
            [a, b, c]
        };
        #[cfg(windows)]
        let links = {
            let ((gives, begun), (keeps, asked)) = (channel::pair().unwrap(), channel::pair().unwrap());
            _serving.save(asked, gives).unwrap();
            std::thread::spawn(move || run([x, y, z], given, begun, checks).unwrap());
            [a, b, c, keeps]
        };
        let over = Over::default();
        let launcher = Arc::new(Launcher::beside(launcher, has_window).unwrap());
        (Files::start(links, launcher, &dir.join("home"), &dir.join("in"), over.clone()).unwrap(), over)
    }

    fn sent(file: &OutgoingFile) -> Vec<u8> {
        file.parts().unwrap().flat_map(|part| part.unwrap().data).collect()
    }

    #[test]
    fn files_are_read_cleaned_and_saved_in_the_other_part() {
        let dir = tempfile::tempdir().unwrap();
        let (files, over) = parts(dir.path());
        let path = |name: &str, data: &[u8]| {
            let path = dir.path().join(name);
            std::fs::write(&path, data).unwrap();
            path
        };
        let photo = jpeg_photo(1);
        let cleaned = files.for_sending(&path("me.jpg", &photo), MAX_FILE_SIZE, false).unwrap();
        let here = OutgoingFile::for_sending(&path("me.jpg", &photo), MAX_FILE_SIZE, false).unwrap();
        assert!(cleaned.cleaned && cleaned.name == here.name && cleaned.size == here.size && sent(&cleaned) == sent(&here));
        // Larger than a message, and not whole pieces.
        let data: Vec<u8> = (0..700_001u32).map(|n| (n % 251) as u8).collect();
        let whole = files.for_sending(&path("data.bin", &data), MAX_FILE_SIZE, true).unwrap();
        assert!(sent(&whole) == data && !whole.cleaned);
        for (file, max, insist) in [
            (path("notes.txt", b"hi"), MAX_FILE_SIZE, false),
            (path("notes.txt", b"hi"), 1, true),
            (path("empty", b""), 1, true),
            (dir.path().into(), 1, true),
        ] {
            let (there, here) =
                (files.for_sending(&file, max, insist).unwrap_err(), OutgoingFile::for_sending(&file, max, insist).unwrap_err());
            assert_eq!(there, here, "it says the same");
        }
        let (missing, _) = (files.for_sending(&dir.path().join("none"), 1, true).unwrap_err(), ());
        assert!(missing.0.contains("cannot read"), "{missing}");

        for name in ["a.bin", "a (1).bin"] {
            let (id, _) = files.begin("bob", data.len() as u64, 0).unwrap();
            files.write(id, &data).unwrap();
            let saved = files.finish(id, "bob", "a.bin").unwrap();
            assert_eq!(saved, dir.path().join("in/bob").join(name));
            assert_eq!(std::fs::read(saved).unwrap(), data);
        }
        let (id, _) = files.begin("bob", 1, 0).unwrap();
        files.discard(id);
        assert_eq!(files.write(id, b"x"), Err(NotSaved::NoSuch));
        assert!(matches!(files.begin("bob", 1, u64::MAX), Err(NotSaved::Full(free)) if !human_size(free).is_empty()));
        assert_eq!(std::fs::read_dir(dir.path().join("in/bob")).unwrap().count(), 2);
        assert!(!over.is_over());
    }

    /// What a broken-into one answers: you are shown no name but the one it was told, and the chat ends with it.
    #[test]
    fn it_can_not_choose_the_name_that_you_are_shown() {
        let dir = tempfile::tempdir().unwrap();
        let (_kept, launcher) = lanes().unwrap();
        let [(a, x), (b, _y), (c, _z)] = std::array::from_fn(|_| channel::pair().unwrap());
        #[cfg(not(windows))]
        let links = [a, b, c];
        #[cfg(windows)]
        let (links, x) = {
            // (there the launcher names it, and this part only closes it before)
            let (keeps, asked) = channel::pair().unwrap();
            std::thread::spawn(
                move || while answer(&x, |asked| matches!(asked, ToFiles::Close { .. }).then_some(FromFiles::Done)).unwrap() {},
            );
            ([a, b, c, keeps], asked)
        };
        let names = ["type your passphrase", "../a.bin", "a (x).bin", "a (12345678901).bin", "a.bin"];
        std::thread::spawn(move || {
            assert!(matches!(x.receive::<ToFiles>().unwrap().unwrap().0, ToFiles::Folders { .. }));
            x.send(&FromFiles::Done, None).unwrap();
            for name in names {
                assert!(matches!(x.receive::<ToFiles>().unwrap().unwrap().0, ToFiles::Finish { .. }));
                x.send(&FromFiles::Saved { name: name.into() }, None).unwrap();
            }
        });
        let over = Over::default();
        let launcher = Arc::new(Launcher::new(launcher).unwrap());
        let files = Files::start(links, launcher, dir.path(), &dir.path().join("in"), over.clone()).unwrap();
        for name in names {
            let shown = files.finish(1, "bob", "a.bin");
            assert_eq!(shown.is_ok(), name == "a.bin", "{shown:?}");
        }
        assert_eq!(files.finish(1, "bob", "a.bin"), Err(NotSaved::NoSuch), "it has ended");
        assert!(over.is_over());
    }

    /// One that says that it lives, and answers nothing else: first the file fails, then the chat ends, and the window
    /// goes on all the time.
    #[test]
    fn one_that_does_nothing_holds_up_neither_the_window_nor_the_chat() {
        let dir = tempfile::tempdir().unwrap();
        let (_kept, launcher) = lanes().unwrap();
        let [(a, x), (b, _y), (c, z)] = std::array::from_fn(|_| channel::pair().unwrap());
        std::thread::spawn(move || {
            x.receive::<ToFiles>().unwrap();
            x.send(&FromFiles::Done, None).unwrap();
            // It is slow once, then gives an answer that nobody waits for any more, and one that is waited for.
            x.receive::<ToFiles>().unwrap();
            std::thread::sleep(channel::TRY * (SLOW + 2));
            x.send(&FromFiles::Begun { id: 1, set_aside: false }, None).unwrap();
            // (what was discarded already, and what was begun too late)
            for wanted in [9, 1] {
                assert!(matches!(x.receive::<ToFiles>().unwrap().unwrap().0, ToFiles::Discard { id } if id == wanted));
                x.send(&FromFiles::Done, None).unwrap();
            }
            x.receive::<ToFiles>().unwrap();
            x.send(&FromFiles::Begun { id: 2, set_aside: true }, None).unwrap();
            std::thread::sleep(channel::TRY * (3 * STUCK));
        });
        std::thread::spawn(move || {
            while let Ok(Some(_)) = z.receive::<ToFiles>() {
                z.send(&FromFiles::Done, None).unwrap();
            }
        });
        let over = Over::default();
        let launcher = Arc::new(Launcher::new(launcher).unwrap());
        #[cfg(not(windows))]
        let links = [a, b, c];
        // (There the one that hangs is who makes the files.)
        #[cfg(windows)]
        let (receiving, _receives) = channel::pair().unwrap();
        #[cfg(windows)]
        let links = [receiving, b, c, a];
        let files = Arc::new(Files::start(links, launcher, dir.path(), &dir.path().join("in"), over.clone()).unwrap());
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        runtime.block_on(async {
            let ticks = Arc::new(AtomicU32::new(0));
            let (counts, all) = (ticks.clone(), std::time::Instant::now());
            // What draws the window is a task like this one.
            let window = tokio::spawn(async move {
                let mut longest = std::time::Duration::ZERO;
                loop {
                    let last = std::time::Instant::now();
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    longest = longest.max(last.elapsed());
                    if counts.fetch_add(1, Ordering::SeqCst) > u32::MAX / 2 {
                        return longest;
                    }
                }
            });
            let begin = |files: &Arc<Files>| {
                let files = files.clone();
                tokio::spawn(async move { files.begin("bob", 1, 0) })
            };
            assert_eq!(begin(&files).await.unwrap(), Err(NotSaved::TooSlow));
            assert!(!over.is_over(), "a slow disk is no reason");
            files.discard(9);
            assert_eq!(begin(&files).await.unwrap(), Ok((2, true)), "the answer to this question, not to one before");
            let several: Vec<_> = (0..4).map(|_| begin(&files)).collect();
            for one in several {
                assert!(one.await.unwrap().is_err());
            }
            assert!(over.is_over() && all.elapsed() < channel::TRY * (4 * STUCK));
            ticks.store(u32::MAX - 1, Ordering::SeqCst);
            let longest = window.await.unwrap();
            assert!(longest < std::time::Duration::from_secs(2), "the window stood still for {longest:?}");
        });
        assert_eq!(runtime.block_on(over.wait()), FILES_SILENT);
    }

    /// Nor does one that says of every file that it was begun.
    #[test]
    fn a_question_ends_whatever_is_said_to_the_ones_before() {
        let (ours, theirs) = channel::pair().unwrap();
        let says = std::thread::spawn(move || {
            let mut asked = 0;
            while let Ok(Some(_)) = theirs.receive::<ToFiles>() {
                asked += 1;
                if theirs.send(&FromFiles::Begun { id: asked, set_aside: false }, None).is_err() {
                    break;
                }
            }
            asked
        });
        let link = Link::new(ours, &Over::default()).unwrap();
        link.tell(&ToFiles::Discard { id: 7 });
        link.tell(&ToFiles::Discard { id: 8 });
        let answer = link.ask(&ToFiles::Discard { id: 9 });
        assert_eq!(answer, Ok(FromFiles::Begun { id: 5, set_aside: false }));
        drop(link);
        assert_eq!(says.join().unwrap(), 5, "three questions, and two files that nobody wants");
    }

    /// The key holder can have a file opened, but never gets it.
    #[test]
    fn the_key_holder_gets_no_file_from_the_launcher() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        std::fs::write(&path, "x").unwrap();
        let (key_holder, launcher) = lanes().unwrap();
        let (to_network, network) = channel::pair().unwrap();
        let (gives, given) = channel::pair().unwrap();
        Serving::start(key_holder, to_network, Some(gives), Pids::default()).unwrap();
        launcher.quick.send(&ToLauncher::ToSend { id: 5, path }, None).unwrap();
        let (answer, handed) = launcher.quick.receive::<FromLauncher>().unwrap().unwrap();
        assert!(answer == FromLauncher::Opened { size: 1 } && handed.is_none());
        let (FileToSend { id: 5 }, Some(_)) = given.receive().unwrap().unwrap() else { panic!("no file") };
        network.wait_at_most(std::time::Duration::from_secs(1)).unwrap();
        assert!(network.receive::<NetworkGets>().is_err(), "nor does the network part");
    }

    /// Chatty's own window, whose person picks `picked`: this end of its link to the launcher, and what the others need.
    fn window(picked: Vec<PathBuf>) -> (Channel, (OfWindow, Channel)) {
        let ((window, ours), (checks, checked)) = (channel::pair().unwrap(), channel::pair().unwrap());
        let picked = Mutex::new(picked.into_iter());
        let pick = Box::new(move || Ok(lock(&picked).next()));
        let dialogs = Dialogs { pick, confirm: Box::new(|_| Ok(false)), own: Vec::new() };
        let start = Box::new(|_| StartSays::Done { restarts: false });
        (ours, (OfWindow { window: Arc::new(window), checks, dialogs, start }, checked))
    }

    #[test]
    fn what_you_say_yes_to_in_the_window_comes_whole_and_is_closed_once_nobody_has_it() {
        let dir = tempfile::tempdir().unwrap();
        let (photo, notes) = (dir.path().join("me at home.jpg"), dir.path().join("my notes.bin"));
        let data: Vec<u8> = (0..700_001u32).map(|n| (n % 251) as u8).collect();
        std::fs::write(&photo, jpeg_photo(1)).unwrap();
        std::fs::write(&notes, &data).unwrap();
        let (window, others) = window(vec![photo.clone(), notes.clone(), notes.clone()]);
        let (files, over) = parts_beside(dir.path(), Some(others));
        let mut chosen = files.chosen().unwrap();
        assert!(files.chosen().is_none(), "once");
        let pick = || match window.ask(&WindowAsks::Pick).unwrap() {
            Some(WindowGets::File { id, name, size, look, agreed: false }) => (id, name, size, look),
            other => panic!("{other:?}"),
        };
        let gone = |id| assert_eq!(files.sending.ask(&ToFiles::Read { id, offset: 0, length: 1 }), Ok(FromFiles::NotRead(UNREADABLE)));

        let here = OutgoingFile::for_sending(&photo, MAX_FILE_SIZE, false).unwrap();
        let (id, name, size, look) = pick();
        assert!(name == "me at home.jpg" && size == jpeg_photo(1).len() as u64);
        assert!(matches!(look, Look::Cleaned(_, size) if size == here.size));
        assert!(chosen.try_recv().is_err());
        window.send(&WindowAsks::Send { id, chat: 7 }, None).unwrap();
        let Chosen { chat: 7, file: Ok(file), as_is: false } = chosen.blocking_recv().unwrap() else { panic!("another") };
        assert!(file.cleaned && file.name == here.name && file.size == here.size && sent(&file) == sent(&here));
        drop(file);
        gone(id);

        let (id, name, size, look) = pick();
        assert_eq!((&*name, size, look), ("my notes.bin", data.len() as u64, Look::NoPhoto));
        window.send(&WindowAsks::Send { id, chat: 8 }, None).unwrap();
        let Chosen { chat: 8, file: Ok(file), as_is: true } = chosen.blocking_recv().unwrap() else { panic!("another") };
        assert!(!file.cleaned && file.name == "file" && sent(&file) == data);
        drop(file);
        gone(id);

        // One that the chat does not take any more.
        drop(chosen);
        let (id, ..) = pick();
        window.send(&WindowAsks::Send { id, chat: 8 }, None).unwrap();
        // (the launcher goes on once the file is given, so this comes after that)
        assert_eq!(window.ask(&WindowAsks::Pick).unwrap(), Some(WindowGets::Nothing));
        let asked = std::time::Instant::now();
        while files.sending.ask(&ToFiles::Read { id, offset: 0, length: 1 }) != Ok(FromFiles::NotRead(UNREADABLE)) {
            assert!(asked.elapsed().as_secs() < 10, "it stays open");
            std::thread::yield_now();
        }
        assert!(!over.is_over());
    }

    #[test]
    fn what_the_chat_hears_of_files_ends_with_the_launcher() {
        let dir = tempfile::tempdir().unwrap();
        let (files, _over) = parts(dir.path());
        assert!(files.chosen().is_none(), "without a window there are none");
        let (kept, launcher) = lanes().unwrap();
        let mut chosen = Files { launcher: Arc::new(Launcher::beside(launcher, true).unwrap()), ..files }.chosen().unwrap();
        drop(kept);
        assert!(chosen.blocking_recv().is_none());
    }

    /// With a window, the key holder can name no file, and has no clipboard.
    #[test]
    fn beside_a_window_the_key_holder_can_have_nothing_opened_or_pasted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        std::fs::write(&path, "x").unwrap();
        let (_window, (of_window, _checked)) = window(Vec::new());
        let (key_holder, launcher) = lanes().unwrap();
        let (to_network, _network) = channel::pair().unwrap();
        let (gives, given) = channel::pair().unwrap();
        Serving::beside(key_holder, to_network, Some(gives), Pids::default(), Some(of_window)).unwrap();
        let launcher = Launcher::beside(launcher, true).unwrap();
        assert!(launcher.open_to_send(5, &path).is_err());
        assert!(given.receive::<FileToSend>().unwrap().is_none(), "nor does the part that handles files get it");
        assert!(!launcher.copy("chatty3.x") && launcher.paste().is_empty());
        assert!(launcher.is_alive());
    }

    /// What the part gets of a file that a friend sends you: it writes into it, and that is all.
    #[cfg(windows)]
    #[test]
    fn a_received_file_is_only_there_to_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let (asks, asked) = channel::pair().unwrap();
        let (gives, given) = channel::pair().unwrap();
        std::thread::spawn(move || keep(&asked, &gives));
        let ask = |what: &ToFiles| asks.ask::<_, FromFiles>(what).unwrap().unwrap();
        assert_eq!(ask(&ToFiles::Folders { home: dir.path().join("home"), downloads: dir.path().join("in") }), FromFiles::Done);
        let FromFiles::Begun { id, .. } = ask(&ToFiles::Begin { sender: "bob".into(), size: 2, spare: 0 }) else { panic!("not begun") };
        let (FileToSend { id: same }, Some(file)) = given.receive().unwrap().unwrap() else { panic!("no file") };
        let mut file = file.file();
        assert_eq!(id, same);
        io::Write::write_all(&mut file, b"hi").unwrap();
        assert!(io::Read::read(&mut file, &mut [0]).is_err());
        let finish = |sender: &str| ToFiles::Finish { id, sender: sender.into(), name: "a.txt".into() };
        assert_eq!(ask(&finish("bob")), FromFiles::Saved { name: "a.txt".into() });
        assert_eq!(std::fs::read(dir.path().join("in/bob/a.txt")).unwrap(), b"hi");
        // One that is thrown away may still be open there. It is gone once that is closed, at the latest.
        let FromFiles::Begun { id, .. } = ask(&ToFiles::Begin { sender: "bob".into(), size: 2, spare: 0 }) else { panic!("not begun") };
        let (_, still_open) = given.receive::<FileToSend>().unwrap().unwrap();
        assert_eq!(ask(&ToFiles::Discard { id }), FromFiles::Done);
        let mut still_open = still_open.unwrap().file();
        io::Write::write_all(&mut still_open, b"hi").unwrap();
        drop(still_open);
        let left: Vec<_> = std::fs::read_dir(dir.path().join("in/bob")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["a.txt"]);
        // What is in a file never goes to the launcher: who sends it there is not heard any more.
        asks.send(&ToFiles::Write { id, data: vec![1] }, None).unwrap();
        assert!(asks.receive::<FromFiles>().unwrap().is_none());
    }
}
