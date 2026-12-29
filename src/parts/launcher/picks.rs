// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The files that you pick or drop in Chatty's own window. Each is opened here and looked at in the part that handles files, and
//! your yes is what lets the key holder have it.
//!
//! One that you pick was named in Windows' own dialog, which the launcher opens. Of one that you drop, only the window part says
//! so: there the launcher itself asks you, in a dialog too. And nothing in Chatty's own folders is ever sent, but what friends sent
//! you.

use std::fs::File;
use std::io::{Error, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use super::super::channel::{self, Channel, Handed};
use super::super::files::{is_late, SLOW};
use super::super::wire::{Checks, Confirmed, FromFiles, Id, WindowAsks, WindowGets};
use super::super::FILES_ENDED;
use super::in_time;
use crate::files::{clean_name, human_size, io_reason, is_device, open_to_send, FileError, Look, MAX_FILE_SIZE, TOO_SLOW};
use crate::protocol::printable;

/// A file that you dropped, for the question about it.
#[derive(Debug)]
pub struct Dropped<'a> {
    pub path: &'a Path,
    pub name: &'a str,
    pub size: u64,
    pub look: &'a Look,
    /// Who gets it, as the window part says.
    pub to: &'a str,
}

impl Dropped<'_> {
    /// What you are asked, with nothing in it that looks like something else.
    #[cfg_attr(not(windows), allow(dead_code))] // (only Windows has that window so far)
    pub fn question(&self) -> String {
        let folder = self.path.parent().unwrap_or(self.path).to_string_lossy();
        let (size, note) = match self.look {
            Look::Cleaned(_, size) => (*size, "Place, date and camera are removed from this photo."),
            Look::NoPhoto => (self.size, "It is sent as it is, and may hold your name or your place."),
            Look::TooLarge => (self.size, "This photo is too large to remove place, date and camera. It is sent as it is."),
            Look::Unreadable => (self.size, "Place, date and camera can't be removed from it. It is sent as it is."),
        };
        let (to, name, folder) = (printable(self.to, 100), printable(self.name, 200), printable(&folder, 400));
        format!("Send this file to {to}?\n\n{name} ({})\nin {folder}\n\n{note}", human_size(size))
    }
}

/// What the launcher asks you itself, in Windows' own dialogs. Each waits for you.
pub struct Dialogs {
    /// Have you pick a file. None: you picked none.
    pub pick: Box<dyn Fn() -> Result<Option<PathBuf>, String> + Send + Sync>,
    /// Whether to send this one.
    pub confirm: Box<dyn Fn(&Dropped) -> Result<bool, String> + Send + Sync>,
    /// The folders that nothing is sent from: see [`own_folders`].
    pub own: Vec<PathBuf>,
}

/// How long a click or key counts for what it leads to: your passphrase may be checked before that.
const FRESH: Duration = Duration::from_secs(10);
/// It comes on another link than what it leads to, which may be faster.
const COMES_WITHIN: Duration = Duration::from_secs(1);

/// Your last click or key in the window, until something was started for it.
#[derive(Default)]
pub struct Used(Mutex<Option<Instant>>, Condvar);

impl Used {
    fn now(&self) {
        *super::lock(&self.0) = Some(Instant::now());
        self.1.notify_all();
    }

    /// Use it up. False: there was none just now.
    pub fn take(&self) -> bool {
        let is_fresh = |at: &Option<Instant>| at.is_some_and(|at| at.elapsed() <= FRESH);
        let waited = self.1.wait_timeout_while(super::lock(&self.0), COMES_WITHIN, |at| !is_fresh(at));
        let mut at = waited.unwrap_or_else(|e| e.into_inner()).0;
        at.take().is_some_and(|at| is_fresh(&Some(at)))
    }
}

/// So many things that the window asks for wait while you look at a dialog.
const MOST_ASKED: usize = 64;

/// Answer the window part at the other end of `window`, one file at a time, until it is gone. `used` hears of each click and key at
/// once, also while a dialog is open.
pub(super) fn serve(window: &Channel, checks: &Channel, confirmed: &Channel, used: &Used, dialogs: &Dialogs) {
    let (tell, asked) = std::sync::mpsc::sync_channel(MOST_ASKED);
    std::thread::scope(|scope| {
        let answers = move || answer(window, asked, checks, confirmed, dialogs);
        if std::thread::Builder::new().name("for-files".into()).spawn_scoped(scope, answers).is_err() {
            return;
        }
        while let Ok(Some((asked, _))) = window.receive() {
            if asked == WindowAsks::Used {
                used.now();
            } else if tell.send(asked).is_err() {
                break;
            }
        }
        drop(tell);
    });
}

/// After a no, nothing else that is dropped is asked about for this long: whoever is in the window part must not wear you out.
const PAUSE: Duration = Duration::from_secs(2);

fn answer(
    window: &Channel,
    asked: std::sync::mpsc::Receiver<WindowAsks>,
    checks: &Channel,
    confirmed: &Channel,
    Dialogs { pick, confirm, own }: &Dialogs,
) {
    let _ = checks.wait_at_most(channel::TRY); // (if it can't be told that, it waits for longer)
    let mut picks = Picks { checks, own, owed: 0, next: 0, in_question: None };
    let mut refused: Option<Instant> = None;
    for asked in asked {
        let answer = match asked {
            WindowAsks::Used => continue,
            WindowAsks::Pick => {
                picks.leave();
                match pick() {
                    Ok(Some(path)) => picks.look(path).map(|file| file.asks(false)),
                    Ok(None) => Ok(WindowGets::Nothing),
                    Err(why) => Err(why),
                }
            }
            WindowAsks::Dropped { path, to } => {
                picks.leave();
                if refused.is_some_and(|at| at.elapsed() < PAUSE) {
                    Err("you just said no to a file. Wait a moment, then drop the next one".into())
                } else if is_here(&path) {
                    let said = picks.look(path.clone()).and_then(|file| {
                        let Confirmed { name, size, look, .. } = file;
                        confirm(&Dropped { path: &path, name, size: *size, look, to: &to }).map(|yes| yes.then(|| file.asks(true)))
                    });
                    if !matches!(said, Ok(Some(_))) {
                        picks.leave();
                    }
                    if matches!(said, Ok(None)) {
                        refused = Some(Instant::now());
                    }
                    said.map(|file| file.unwrap_or(WindowGets::Nothing))
                } else {
                    Err("only a file on a drive of this computer can be sent".into())
                }
            }
            WindowAsks::Send { id, chat } => match picks.give(id, chat, confirmed) {
                Ok(()) => continue,
                Err(why) => Ok(WindowGets::Warning { why: format!("The file was not sent: {why}") }),
            },
            WindowAsks::Leave { id } => {
                if picks.is_in_question(id) {
                    picks.leave();
                }
                continue;
            }
        };
        if window.send(&answer.unwrap_or_else(|why| WindowGets::Refused { why }), None).is_err() {
            break;
        }
    }
    picks.leave();
}

/// Whether a path that the window part names may be opened. Whoever is in there may name any, and to open one on another
/// computer, or a device, would do something out there.
fn is_here(path: &Path) -> bool {
    if cfg!(windows) {
        path.to_str().is_some_and(|path| is_on_a_drive(path) && !is_far_away(path))
    } else {
        path.is_absolute()
    }
}

/// The rule for Windows: `C:\...`, and nothing in it that Windows takes for more than names.
fn is_on_a_drive(path: &str) -> bool {
    let [letter, b':', b'\\', ..] = path.as_bytes() else { return false };
    let names = &path[3..];
    letter.is_ascii_alphabetic() && !names.contains([':', '/']) && !names.split('\\').any(is_device)
}

/// Whether the letter stands for a folder on another computer.
#[cfg(windows)]
#[allow(unsafe_code)]
fn is_far_away(path: &str) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows_sys::Win32::System::WindowsProgramming::DRIVE_REMOTE;
    let drive = crate::winapi::wide(&path[..3]);
    // SAFETY: a text that ends with a zero.
    unsafe { GetDriveTypeW(drive.as_ptr()) == DRIVE_REMOTE }
}
#[cfg(not(windows))]
fn is_far_away(_path: &str) -> bool {
    false
}

impl Confirmed {
    /// What the window hears of it. `agreed`: the launcher asked you already.
    fn asks(&self, agreed: bool) -> WindowGets {
        WindowGets::File { id: self.id, name: self.name.clone(), size: self.size, look: self.look, agreed }
    }
}

/// The folders of the Chatty that was started with `arguments`, and of the usual one, with their profiles, and that of the program
/// that only an administrator can change. (They need not be there yet.)
#[cfg_attr(not(windows), allow(dead_code))] // (as above)
pub fn own_folders(arguments: &[std::ffi::OsString]) -> Vec<PathBuf> {
    let homes = [super::starts::home_in(arguments).map(PathBuf::from), Some(crate::cli::default_home())];
    let homes = homes.into_iter().flatten().map(|home| crate::profiles::base(&home));
    let mut folders: Vec<PathBuf> = homes.flat_map(|home| [crate::profiles::folder(&home), Some(home)]).flatten().collect();
    if cfg!(windows) {
        folders.extend(crate::lockdown::program().and_then(|program| Some(program.parent()?.to_owned())));
    }
    folders
}

/// Whether `file`, which was opened at `path`, is in one of `folders`, by whatever way that path led there.
fn is_own(file: &File, path: &Path, folders: &[PathBuf]) -> Result<bool, String> {
    let cannot = |e: Error| format!("it can't be told in which folder it is: {}", io_reason(&e));
    let file = place_of(file, path).map_err(cannot)?;
    for folder in folders {
        let of_profiles = crate::profiles::is_folder_of_them(folder);
        let folder = match folder_at(folder) {
            Ok(folder) => folder,
            Err(e) if e.kind() == ErrorKind::NotFound => continue, // (so nothing is in it)
            Err(e) => return Err(cannot(e)),
        };
        let Ok(within) = file.strip_prefix(&folder) else { continue };
        let names: Vec<_> = within.iter().collect();
        if names.is_empty() {
            return Ok(true);
        }
        // What friends sent: in `received` of the home itself, or of a profile's, which is in the folder of profiles now, or was in
        // the home before.
        let received = |at: usize| names.len() > at + 1 && names[at] == "received";
        let from_friends = match of_profiles {
            true => received(1),
            false => received(0) || (names[0] == crate::profiles::BEFORE && received(2)),
        };
        return Ok(!from_friends);
    }
    Ok(false)
}

/// Where an open file is, without links or short names in it.
#[cfg(not(windows))]
fn place_of(_: &File, path: &Path) -> Result<PathBuf, Error> {
    path.canonicalize()
}
#[cfg(not(windows))]
fn folder_at(path: &Path) -> Result<PathBuf, Error> {
    path.canonicalize()
}
/// As Windows' kernel names it, which it can for every drive, also one without a letter.
#[cfg(windows)]
#[allow(unsafe_code)]
fn place_of(file: &File, _: &Path) -> Result<PathBuf, Error> {
    use std::os::windows::{ffi::OsStringExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, VOLUME_NAME_NT};
    let mut place = vec![0u16; 1 << 15];
    // SAFETY: an open handle, and a buffer with its size.
    let length = unsafe {
        GetFinalPathNameByHandleW(file.as_raw_handle(), place.as_mut_ptr(), place.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_NT)
    };
    match length as usize {
        0 => Err(Error::last_os_error()),
        length if length >= place.len() => Err(ErrorKind::InvalidFilename.into()),
        length => Ok(std::ffi::OsString::from_wide(&place[..length]).into()),
    }
}
#[cfg(windows)]
fn folder_at(path: &Path) -> Result<PathBuf, Error> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    // (only to ask about it, which its access list hardly ever refuses)
    let folder = std::fs::OpenOptions::new().access_mode(0).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path)?;
    place_of(&folder, path)
}

struct Picks<'a> {
    /// To the part that handles files.
    checks: &'a Channel,
    /// See [`Dialogs`].
    own: &'a [PathBuf],
    /// Answers still to come from there that nobody waits for any more.
    owed: u32,
    /// The number of the next file. None has the number of one before.
    next: Id,
    /// What the window asks you about now. (Its chat is not known before your yes.)
    in_question: Option<Confirmed>,
}

impl Picks<'_> {
    fn look(&mut self, path: PathBuf) -> Result<&Confirmed, String> {
        let name = clean_name(&path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default());
        let shown = path.display().to_string();
        // (the window part is not told where it is)
        let own = self.own.to_owned();
        let open = move || {
            let (file, size) = open_to_send(&path)?;
            match is_own(&file, &path, &own) {
                Ok(false) => Ok((file, size)),
                Ok(true) => Err(FileError("that file is Chatty's own. It can't be sent".into())),
                Err(why) => Err(FileError(format!("cannot send {}: {why}", path.display()))),
            }
        };
        let (file, size) = in_time(open).map_err(|e| e.0.replace(&shown, &name))?;
        if size > MAX_FILE_SIZE {
            return Err(format!("{name} is {}; you can send files up to {}", human_size(size), human_size(MAX_FILE_SIZE)));
        }
        let id = self.next;
        self.next = id.checked_add(1).ok_or("that is too many files for one chat")?;
        let look = match self.ask(&Checks::Look { id }, Some(file.into())) {
            Ok(FromFiles::Seen(Look::Cleaned(_, size))) if size == 0 || size > MAX_FILE_SIZE => Look::Unreadable,
            Ok(FromFiles::Seen(look)) => look,
            other => {
                self.tell(&Checks::Close { id });
                let why = match other {
                    Ok(FromFiles::NotRead(number)) => io_reason(&Error::from_raw_os_error(number)),
                    Ok(_) => "the part of Chatty that handles files gave another answer".into(),
                    Err(why) => why.into(),
                };
                return Err(format!("cannot read {name}: {why}"));
            }
        };
        Ok(self.in_question.insert(Confirmed { id, chat: 0, name, size, look }))
    }

    fn is_in_question(&self, id: Id) -> bool {
        self.in_question.as_ref().is_some_and(|file| file.id == id)
    }

    /// You said yes to file `id`. If that is not the one in question, it means nothing.
    fn give(&mut self, id: Id, chat: u32, confirmed: &Channel) -> Result<(), String> {
        let Some(file) = self.in_question.take_if(|file| file.id == id) else { return Ok(()) };
        let given = match self.ask(&Checks::Give { id }, None) {
            Ok(FromFiles::Done) => confirmed.send(&Confirmed { chat, ..file }, None).map_err(|e| io_reason(&e)),
            Ok(_) => Err("too many files are being sent at once".into()),
            Err(why) => Err(why.into()),
        };
        if given.is_err() {
            self.tell(&Checks::Close { id });
        }
        given
    }

    /// Close the file in question, if there is one.
    fn leave(&mut self) {
        if let Some(Confirmed { id, .. }) = self.in_question.take() {
            self.tell(&Checks::Close { id });
        }
    }

    /// Ask, and wait for the answer, but not for ever: a disk may be slow.
    fn ask(&mut self, what: &Checks, file: Option<Handed>) -> Result<FromFiles, &'static str> {
        self.send(what, file)?;
        let mut waited = 0;
        loop {
            match self.checks.receive() {
                Ok(Some((answer, _))) => {
                    self.owed -= 1;
                    if self.owed == 0 {
                        return Ok(answer);
                    }
                }
                Err(e) if is_late(&e) && waited < SLOW => waited += 1,
                Err(e) if is_late(&e) => return Err(TOO_SLOW),
                _ => return Err(FILES_ENDED),
            }
        }
    }

    /// The same for what has no answer that matters.
    fn tell(&mut self, what: &Checks) {
        let _ = self.send(what, None); // (if that part has ended, all it had is closed)
    }

    fn send(&mut self, what: &Checks, file: Option<Handed>) -> Result<(), &'static str> {
        self.checks.send(what, file).map_err(|_| FILES_ENDED)?;
        self.owed += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::thread::JoinHandle;

    use super::super::super::channel::pair;
    use super::super::super::files;
    use super::super::super::wire::ToFiles;
    use super::*;
    use crate::clean::tests::jpeg_photo;

    type Picked = Result<Option<PathBuf>, String>;

    fn dropped(path: impl Into<PathBuf>) -> WindowAsks {
        WindowAsks::Dropped { path: path.into(), to: "bob".into() }
    }

    struct Parts {
        /// The window part's end.
        window: Channel,
        /// The key holder's ends: what it asks the part that handles files, and where it hears of a yes.
        sending: Channel,
        confirmed: Channel,
        serves: JoinHandle<()>,
        _kept: [Channel; 3],
    }

    /// The launcher, whose person picks `picked`, beside a part that handles files.
    fn launcher(picked: Vec<Picked>, checks: Channel) -> (Channel, Channel, JoinHandle<()>) {
        launcher_that(picked, checks, Vec::new(), |_| true)
    }

    /// The same, with these folders of its own, and what the person says of what is dropped.
    fn launcher_that(
        picked: Vec<Picked>,
        checks: Channel,
        own: Vec<PathBuf>,
        says: impl Fn(&Dropped) -> bool + Send + Sync + 'static,
    ) -> (Channel, Channel, JoinHandle<()>) {
        let ((window, asked), (confirmed, tells)) = (pair().unwrap(), pair().unwrap());
        let picked = Mutex::new(picked.into_iter());
        let pick = Box::new(move || picked.lock().unwrap().next().unwrap());
        let dialogs = Dialogs { pick, confirm: Box::new(move |file| Ok(says(file))), own };
        (window, confirmed, std::thread::spawn(move || serve(&asked, &checks, &tells, &Used::default(), &dialogs)))
    }

    fn parts(picked: Vec<Picked>) -> Parts {
        parts_that(picked, Vec::new(), |_| true)
    }

    fn parts_that(picked: Vec<Picked>, own: Vec<PathBuf>, says: impl Fn(&Dropped) -> bool + Send + Sync + 'static) -> Parts {
        let (checks, checked) = pair().unwrap();
        let (window, confirmed, serves) = launcher_that(picked, checks, own, says);
        let [(receiving, x), (sending, y), (alive, z), (to_files, given)] = std::array::from_fn(|_| pair().unwrap());
        // (nothing is received here)
        #[cfg(not(windows))]
        let place = PathBuf::new();
        #[cfg(windows)]
        let place = pair().unwrap().1;
        std::thread::spawn(move || files::run([x, y, z], given, place, Some(checked)));
        Parts { window, sending, confirmed, serves, _kept: [receiving, alive, to_files] }
    }

    impl Parts {
        fn ask(&self, what: &WindowAsks) -> WindowGets {
            self.window.ask_for(what, 1).unwrap().unwrap()
        }

        fn file(&self, what: &WindowAsks) -> Id {
            match self.ask(what) {
                WindowGets::File { id, .. } => id,
                other => panic!("{other:?}"),
            }
        }

        fn say(&self, what: WindowAsks) {
            self.window.send(&what, None).unwrap();
        }

        /// The key holder asks for file `id` by itself, and gets none of it.
        fn is_out_of_reach(&self, id: Id) {
            let ask = |what| self.sending.ask::<ToFiles, FromFiles>(&what).unwrap().unwrap();
            assert!(matches!(ask(ToFiles::Look { id }), FromFiles::NotRead(_)));
            assert!(matches!(ask(ToFiles::Read { id, offset: 0, length: 9 }), FromFiles::NotRead(_)));
            assert_eq!(ask(ToFiles::Close { id }), FromFiles::Done);
        }

        /// The window closes. All that the key holder was told until then.
        fn end(self) -> (Vec<Confirmed>, Channel) {
            drop(self.window);
            self.serves.join().unwrap();
            let heard = std::iter::from_fn(|| self.confirmed.receive().unwrap().map(|(file, _)| file)).collect();
            (heard, self.sending)
        }
    }

    /// Wait until no part has the file at `path` open. (They are threads of this process here.)
    #[cfg(target_os = "linux")]
    fn until_closed(path: &Path) {
        let asked = std::time::Instant::now();
        let is_open = |entry: std::fs::DirEntry| std::fs::read_link(entry.path()).is_ok_and(|open| open == path);
        while std::fs::read_dir("/proc/self/fd").unwrap().any(|entry| entry.is_ok_and(is_open)) {
            assert!(asked.elapsed().as_secs() < 10, "it stays open");
            std::thread::yield_now();
        }
    }

    #[cfg(windows)]
    fn until_closed(_: &Path) {}

    /// The point of all this: without your yes the key holder gets nothing, whatever it asks for.
    #[test]
    fn the_key_holder_gets_nothing_before_your_yes_and_nothing_after_a_no() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().canonicalize().unwrap();
        for (name, data) in [("notes.txt", b"my secret".to_vec()), ("me.jpg", jpeg_photo(1))] {
            let path = folder.join(name);
            std::fs::write(&path, data).unwrap();
            let parts = parts((0..4).map(|_| Ok(Some(path.clone()))).chain([Ok(None)]).collect());
            let first = parts.file(&WindowAsks::Pick);
            (0..first + 9).for_each(|id| parts.is_out_of_reach(id));
            // A no.
            parts.say(WindowAsks::Leave { id: first });
            until_closed(&path);
            parts.is_out_of_reach(first);
            parts.say(WindowAsks::Send { id: first, chat: 1 });
            // A yes to one that is not in question, and a no: neither says anything of the one that is.
            let second = parts.file(&WindowAsks::Pick);
            assert!(second > first, "no number comes again");
            for id in [first, second + 1, Id::MAX] {
                parts.say(WindowAsks::Send { id, chat: 1 });
                parts.say(WindowAsks::Leave { id });
            }
            // Another one in its place.
            let third = parts.file(&WindowAsks::Pick);
            parts.say(WindowAsks::Send { id: second, chat: 1 });
            assert_eq!(second + 1, third);
            [second, third].into_iter().for_each(|id| parts.is_out_of_reach(id));
            // A yes, though the key holder had it closed before, and a second one.
            parts.say(WindowAsks::Send { id: third, chat: 5 });
            parts.say(WindowAsks::Send { id: third, chat: 6 });
            let last = parts.file(&WindowAsks::Pick);
            let read = parts.sending.ask(&ToFiles::Read { id: third, offset: 0, length: 9 }).unwrap();
            assert!(matches!(read, Some(FromFiles::Data(data)) if data.len() == 9));
            parts.is_out_of_reach(last);
            assert_eq!(parts.sending.ask(&ToFiles::Close { id: third }).unwrap(), Some(FromFiles::Done));
            // The one in question goes with the window.
            let (heard, sending) = parts.end();
            assert_eq!(heard.iter().map(|file| (file.id, file.chat, &*file.name)).collect::<Vec<_>>(), [(third, 5, name)]);
            until_closed(&path);
            let read = sending.ask(&ToFiles::Read { id: last, offset: 0, length: 9 }).unwrap();
            assert!(matches!(read, Some(FromFiles::NotRead(_))));
        }
    }

    #[test]
    fn a_file_that_can_not_be_sent_is_refused_with_one_answer() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::write(path("empty"), "").unwrap();
        std::fs::write(path("notes.txt"), "hi").unwrap();
        std::fs::File::create(path("large")).unwrap().set_len(MAX_FILE_SIZE + 1).unwrap();
        let parts = parts(vec![Err("there is no dialog".into()), Ok(None), Ok(Some(path("large"))), Ok(Some(path("none")))]);
        let refused = |what: &WindowAsks, words: &str| match parts.ask(what) {
            WindowGets::Refused { why } => {
                assert!(why.contains(words) && !why.contains(&*dir.path().to_string_lossy()), "{why}");
            }
            other => panic!("{other:?}"),
        };
        refused(&WindowAsks::Pick, "there is no dialog");
        assert_eq!(parts.ask(&WindowAsks::Pick), WindowGets::Nothing);
        refused(&WindowAsks::Pick, "large is 1.0 GB; you can send");
        refused(&WindowAsks::Pick, "cannot read none");
        refused(&dropped(path("empty")), "empty is empty");
        refused(&dropped(dir.path()), "is not a file");
        for far in ["notes.txt", "./notes.txt", "../notes.txt"] {
            refused(&dropped(far), "on a drive of this computer");
        }
        let file = WindowGets::File { id: 0, name: "notes.txt".into(), size: 2, look: Look::NoPhoto, agreed: true };
        assert_eq!(parts.ask(&dropped(path("notes.txt"))), file);
        assert!(parts.end().0.is_empty());
    }

    /// The link takes no other, and the window shows it.
    #[cfg(unix)]
    #[test]
    fn a_name_with_what_no_name_should_have_comes_without_it() {
        let dir = tempfile::tempdir().unwrap();
        let long = format!("{}.pdf", "ž".repeat(120));
        let names = [("a\nb\u{202e}\\c.txt", "c.txt"), ("..\u{1b}", "file"), (&long, &*format!("{}.pdf", "ž".repeat(98)))];
        let parts = parts(Vec::new());
        for (name, shown) in names {
            std::fs::write(dir.path().join(name), "hi").unwrap();
            match parts.ask(&dropped(dir.path().join(name))) {
                WindowGets::File { name, .. } => assert_eq!(name, shown),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn on_windows_only_a_path_on_a_drive_is_opened() {
        for here in ["C:\\a.txt", "d:\\my files\\a b.jpg", "C:\\ąčę\\console.txt", "C:\\a\\..\\b"] {
            assert!(is_on_a_drive(here), "{here}");
        }
        let elsewhere = ["\\\\server\\share\\a", "//server/share/a", "\\\\?\\C:\\a", "\\\\?\\UNC\\server\\a", "\\\\.\\COM1", "\\??\\C:\\a"];
        let odd = ["", "a.txt", "C:", "C:a.txt", "C:/a.txt", "\\a.txt", "/a", "1:\\a", "ž:\\a", "CC:\\a", " C:\\a", "file://server/a"];
        let more = ["C:\\a.txt:hidden", "C:\\a/b", "C:\\NUL", "C:\\a\\con.txt", "C:\\a\\COM1 .x", "C:\\aux\\b"];
        for path in elsewhere.into_iter().chain(odd).chain(more) {
            assert!(!is_on_a_drive(path), "{path}");
        }
    }

    /// An answer that comes too late is not taken for the next one, and what it is about is closed.
    #[test]
    fn a_part_that_is_too_slow_holds_up_only_the_file_that_it_is_about() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.txt");
        std::fs::write(&path, "hi").unwrap();
        let (checks, checked) = pair().unwrap();
        let (window, confirmed, serves) = launcher(Vec::new(), checks);
        let slow = std::thread::spawn(move || {
            let next = || checked.receive::<Checks>().unwrap().map(|(asked, _)| asked);
            let answer = |answer| checked.send(&answer, None).unwrap();
            assert_eq!([next(), next()], [Some(Checks::Look { id: 0 }), Some(Checks::Close { id: 0 })]);
            answer(FromFiles::Seen(Look::TooLarge));
            answer(FromFiles::Done);
            assert_eq!(next(), Some(Checks::Look { id: 1 }));
            answer(FromFiles::Seen(Look::NoPhoto));
            // It does not give the next one either.
            assert_eq!(next(), Some(Checks::Give { id: 1 }));
            answer(FromFiles::NotRead(5));
            assert_eq!(next(), Some(Checks::Close { id: 1 }));
            answer(FromFiles::Done);
        });
        let dropped = dropped(path);
        let answer = |what: &WindowAsks| window.ask_for::<_, WindowGets>(what, 1).unwrap().unwrap();
        assert!(matches!(answer(&dropped), WindowGets::Refused { why } if why.contains(TOO_SLOW)));
        assert!(matches!(answer(&dropped), WindowGets::File { id: 1, look: Look::NoPhoto, .. }));
        assert!(matches!(answer(&WindowAsks::Send { id: 1, chat: 1 }), WindowGets::Warning { .. }));
        slow.join().unwrap();
        // It has ended, and says so each time.
        assert!(matches!(answer(&dropped), WindowGets::Refused { why } if why.contains(FILES_ENDED)));
        drop(window);
        serves.join().unwrap();
        assert!(confirmed.receive::<Confirmed>().unwrap().is_none());
    }

    /// Whoever is in the window part has no yes of its own for a file that it names, and hears nothing of one before yours.
    #[test]
    fn what_is_dropped_is_sent_only_after_your_yes_to_the_launcher() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.txt");
        std::fs::write(&path, "hi").unwrap();
        let asked = std::sync::Arc::new(Mutex::new(Vec::new()));
        let (tells, whole) = (asked.clone(), path.clone());
        let parts = parts_that(vec![Ok(None)], Vec::new(), move |file| {
            assert!(file.question().starts_with("Send this file to bob?\n\nnotes.txt (2 bytes)\nin "), "{}", file.question());
            assert!(file.path == whole && file.size == 2 && *file.look == Look::NoPhoto);
            let mut asked = tells.lock().unwrap();
            asked.push((file.name.to_owned(), file.to.to_owned()));
            asked.len() > 1
        });
        assert_eq!(parts.ask(&dropped(&path)), WindowGets::Nothing);
        // No number that it could make up is a yes.
        (0..9).for_each(|id| parts.say(WindowAsks::Send { id, chat: 77 }));
        assert_eq!(parts.ask(&WindowAsks::Pick), WindowGets::Nothing);
        (0..9).for_each(|id| parts.is_out_of_reach(id));
        // Nor does it wear you out with the next question at once.
        assert!(matches!(parts.ask(&dropped(&path)), WindowGets::Refused { why } if why.contains("just said no")));
        assert_eq!(asked.lock().unwrap().len(), 1);
        std::thread::sleep(PAUSE);
        let WindowGets::File { id, agreed: true, .. } = parts.ask(&dropped(&path)) else { panic!("no file") };
        parts.say(WindowAsks::Send { id, chat: 7 });
        assert_eq!(*asked.lock().unwrap(), [("notes.txt".into(), "bob".into()), ("notes.txt".into(), "bob".into())]);
        assert_eq!(parts.end().0.iter().map(|file| (file.id, file.chat)).collect::<Vec<_>>(), [(id, 7)]);
    }

    #[test]
    fn nothing_of_chattys_own_is_sent_whatever_leads_there() {
        let dir = tempfile::tempdir().unwrap();
        // (with Windows' own slashes there, as what is dropped comes with)
        let path = |name: &str| name.split('/').fold(dir.path().to_owned(), |path, name| path.join(name));
        let own = [
            ".chatty/identity.key",
            ".chatty/inbox/onion/hostname",
            ".chatty/profiles/old/store.json",
            ".chatty/received",
            ".chatty/sent/received/x",
            ".chatty-profiles/work/identity.key",
            ".chatty-profiles/received",
            "Program/chatty.exe",
        ];
        let sent = [
            ".chatty/received/bob/a.txt",
            ".chatty/profiles/old/received/bob/a.txt",
            ".chatty-profiles/work/received/bob/a.txt",
            ".chatty-notes/a.txt",
            "a.txt",
        ];
        for file in own.iter().chain(&sent).filter(|file| !file.ends_with("chatty/received")) {
            std::fs::create_dir_all(path(file).parent().unwrap()).unwrap();
            std::fs::write(path(file), "x").unwrap();
        }
        let mut ways: Vec<PathBuf> = own.iter().filter(|file| !file.ends_with("chatty/received")).map(|file| path(file)).collect();
        ways.push(path(".chatty-notes/../.chatty/identity.key"));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(path(".chatty"), path("link")).unwrap();
            std::os::unix::fs::symlink(path(".chatty/identity.key"), path("link.txt")).unwrap();
            ways.extend([path("link/identity.key"), path("link.txt")]);
        }
        #[cfg(windows)]
        ways.push(path(".CHATTY/IDENTITY.KEY"));
        let folders = || vec![path(".chatty-profiles"), path(".chatty"), path("Program"), path("not there")];
        let picked = ways.iter().cloned().map(|path| Ok(Some(path))).collect();
        let nobody_asked = |file: &Dropped| panic!("asked about {file:?}");
        let parts = parts_that(picked, folders(), nobody_asked);
        for way in &ways {
            for what in [WindowAsks::Pick, dropped(way)] {
                let WindowGets::Refused { why } = parts.ask(&what) else { panic!("{} is sent", way.display()) };
                assert!(why.contains("Chatty's own"), "{}: {why}", way.display());
            }
        }
        assert!(parts.end().0.is_empty());
        let parts = parts_that(sent.iter().map(|file| Ok(Some(path(file)))).collect(), folders(), |_| true);
        for file in sent {
            assert!(matches!(parts.ask(&WindowAsks::Pick), WindowGets::File { .. }), "{file}");
        }
    }

    #[test]
    fn a_click_is_good_for_one_thing_and_counts_also_while_a_dialog_is_open() {
        let used = Used::default();
        assert!(!used.take());
        used.now();
        used.now();
        assert!(used.take() && !used.take());
        *used.0.lock().unwrap() = Instant::now().checked_sub(FRESH + Duration::from_secs(1));
        assert!(!used.take(), "that was long ago");

        let ((window, asked), (checks, _checked), (tells, _confirmed)) = (pair().unwrap(), pair().unwrap(), pair().unwrap());
        let (opens, open) = std::sync::mpsc::channel();
        let (closes, closed) = std::sync::mpsc::channel::<()>();
        let closed = Mutex::new(closed);
        let pick = Box::new(move || {
            opens.send(()).unwrap();
            closed.lock().unwrap().recv().unwrap();
            Ok(None)
        });
        let dialogs = Dialogs { pick, confirm: Box::new(|_| Ok(false)), own: Vec::new() };
        std::thread::scope(|scope| {
            scope.spawn(|| serve(&asked, &checks, &tells, &used, &dialogs));
            window.send(&WindowAsks::Pick, None).unwrap();
            open.recv().unwrap();
            window.send(&WindowAsks::Used, None).unwrap();
            assert!(used.take());
            closes.send(()).unwrap();
            assert_eq!(window.receive::<WindowGets>().unwrap().unwrap().0, WindowGets::Nothing);
            drop(window);
        });
    }

    #[test]
    fn chattys_own_folders_are_those_of_every_profile_whichever_was_opened() {
        for home in ["/x/home", "/x/home/profiles/old"] {
            let folders = own_folders(&["--home".into(), home.into()]);
            assert!(folders.contains(&"/x/home".into()) && folders.contains(&"/x/home-profiles".into()), "{folders:?}");
            assert!(folders.contains(&crate::profiles::base(&crate::cli::default_home())), "{folders:?}");
        }
    }
}
