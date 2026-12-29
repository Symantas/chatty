// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Erasing Chatty from this computer: `chatty wipe`, the panic key in the chat
//! window, and the erase you can have Chatty do when it finds a debugger.
//!
//! The key goes first, because the rest is of no use without it: the secret in
//! the keyring, then `identity.key`, which is overwritten too. What is left of
//! either (in a backup, a snapshot, the spare blocks of an SSD) opens nothing
//! alone. Then go the keyring's record of your contact list, and the files.
//!
//! What was chosen is written into [`MARKER`] before anything is erased, and
//! that file goes last. So a power cut at any moment leaves either everything,
//! or a marker with which the next start finishes the job. Every step can
//! therefore be done twice. That start asks again before it takes anything
//! outside the folder that the marker is in ([`chosen`]).
//!
//! Only files with a name that Chatty gives its own are erased, in folders that
//! are its own. A symbolic link is never followed, and whatever else is there
//! stays, and is named. A new file of Chatty's has to be added here too.

use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use crate::install::Place;
use crate::json::{self, Value};
use crate::keystore::{is_there, make_private_dir, no_follow, read_private, sync_parent, write_private, KeyStore};
use crate::profiles::{self, profile_homes};
use crate::tor_auth;

/// In your Chatty folder from the first moment of an erase to the last.
pub const MARKER: &str = "wipe.pending";
const FORMAT: &str = "chatty-wipe-v1";
const KEY: &str = "identity.key";
/// How many names of what stays are shown.
const SHOWN: usize = 20;

/// What to erase, apart from your keys, contacts and settings in one home.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Choices {
    /// The homes of all your other profiles too.
    pub all: bool,
    /// The files these friends sent you: each has a folder with their name.
    pub received: Vec<String>,
    /// The installed program, and what it downloaded.
    pub program: bool,
}

/// Where an installed Chatty is.
#[derive(Clone, Debug)]
pub struct Installed {
    pub place: Place,
    /// What can be made again: Tor, and the folder it was built in.
    pub data: PathBuf,
    /// The program that only an administrator can change, if there is one.
    pub locked: Option<PathBuf>,
}

impl Installed {
    pub fn here() -> Option<Installed> {
        Some(Installed { place: Place::here()?, data: crate::install::data()?, locked: crate::lockdown::locked() })
    }
}

/// What an erase needs to know of this computer; tests give it one of their own.
pub struct Tools<'a> {
    /// The store in a home, with its keyring.
    pub store: &'a dyn Fn(&Path) -> KeyStore,
    /// Where a home's received files are.
    pub received: &'a dyn Fn(&Path) -> PathBuf,
    pub installed: Option<Installed>,
    /// Takes away what the system itself keeps for Chatty's processes, which all homes share.
    pub containers: &'a dyn Fn() -> Result<(), String>,
    /// Asked before every step: false is a power cut.
    pub power: &'a dyn Fn() -> bool,
}

/// The power went. Only a test sees this.
#[derive(Debug, PartialEq, Eq)]
pub struct Cut;

type Step<T = ()> = Result<T, Cut>;

/// What came of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Is not Chatty's, or was not to be erased.
    pub kept: Vec<String>,
    /// Should be gone, and is not: the marker stays, and the next start tries again.
    pub unfinished: Vec<String>,
    pub notes: Vec<String>,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = |title: &str, lines: &[String]| -> fmt::Result {
            if lines.is_empty() {
                return Ok(());
            }
            writeln!(f, "{title}")?;
            for line in lines.iter().take(SHOWN) {
                writeln!(f, "  - {}", crate::protocol::printable(line, 500))?;
            }
            if lines.len() > SHOWN {
                writeln!(f, "  - and {} more", lines.len() - SHOWN)?;
            }
            Ok(())
        };
        list("NOT erased, although it should be. The next start of Chatty tries again:", &self.unfinished)?;
        list("Left where it is:", &self.kept)?;
        list("Good to know:", &self.notes)?;
        if self.unfinished.is_empty() {
            write!(f, "Chatty's keys and files here are erased. Copies elsewhere (backups, snapshots) are not: delete those yourself.")
        } else {
            write!(f, "The erase is not finished.")
        }
    }
}

// --- the marker ----------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Marker {
    choices: Choices,
    /// A secret that the keyring would not give up, though the file that names it is gone.
    device: Option<String>,
}

impl Marker {
    fn encode(&self) -> Vec<u8> {
        let mut fields = vec![
            ("format", Value::str(FORMAT)),
            ("all", Value::Bool(self.choices.all)),
            ("received", Value::Array(self.choices.received.iter().map(Value::str).collect())),
            ("program", Value::Bool(self.choices.program)),
        ];
        if let Some(name) = &self.device {
            fields.push(("device", Value::str(name)));
        }
        json::dumps_pretty(&Value::object(fields)).unwrap_or_default().into_bytes()
    }

    /// Strictly: from anything else than what Chatty writes, nothing is erased.
    fn parse(raw: &[u8]) -> Option<Marker> {
        let data = json::parse(raw).ok()?;
        let yes = |name: &str| if let Some(Value::Bool(yes)) = data.get(name) { Some(*yes) } else { None };
        let device = match data.get("device") {
            None => None,
            Some(name) => Some(name.as_str().filter(|name| name.len() <= 128 && name.bytes().all(|b| b.is_ascii_hexdigit()))?.to_owned()),
        };
        if data.get("format")?.as_str()? != FORMAT || data.as_object()?.len() != 4 + usize::from(device.is_some()) {
            return None;
        }
        let Some(Value::Array(names)) = data.get("received") else { return None };
        let received = names.iter().map(|name| Some(name.as_str().filter(|name| is_friend(name))?.to_owned())).collect::<Option<_>>()?;
        Some(Marker { choices: Choices { all: yes("all")?, received, program: yes("program")? }, device })
    }

    fn read(home: &Path) -> Result<Option<Marker>, String> {
        let path = home.join(MARKER);
        let raw = match read_private(&path) {
            Ok((raw, _)) => raw,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(not_ours(&path, &e.to_string())),
        };
        Marker::parse(&raw).map(Some).ok_or_else(|| not_ours(&path, "Chatty did not write this"))
    }
}

fn not_ours(path: &Path, why: &str) -> String {
    format!(
        "{} says that an erase was not finished, but it cannot be used: {why}. Nothing was erased. If you wanted Chatty erased, \
         delete that file, then run: chatty wipe. If not, delete it, and find out what put it there",
        path.display()
    )
}

/// The home whose erase has to be finished before anything is done with `home`: that one,
/// the one that `home` is a profile of, or another profile beside it.
pub fn pending(home: &Path) -> Result<Option<PathBuf>, String> {
    if Marker::read(home)?.is_some() {
        return Ok(Some(home.to_path_buf()));
    }
    let main = profiles::base(home);
    if Marker::read(&main)?.is_some_and(|marker| marker.choices.all) {
        return Ok(Some(main));
    }
    // Another profile's, whose key is there until somebody goes on. (What is wrong with a marker is said when that one is opened.)
    let profiles = profile_homes(&main).unwrap_or_default();
    let others = std::iter::once(main).chain(profiles);
    Ok(others.into_iter().find(|other| matches!(Marker::read(other), Ok(Some(_)))))
}

/// What the unfinished erase in `home` was to take, as its marker says. Whoever can write into that folder can have
/// written it, hostile code in the part of Chatty with your keys too: so it is believed about that folder alone.
/// Ask before [`finish`] takes anything beyond it.
pub fn chosen(home: &Path) -> Result<Choices, String> {
    Ok(Marker::read(home)?.unwrap_or_default().choices)
}

// --- erasing -------------------------------------------------------------------------------

/// Erase what is in `home`. First the choice is written down.
pub fn start(home: &Path, choices: Choices, tools: &Tools) -> Step<Report> {
    let mut eraser = Eraser { tools, main: home, report: Report::default() };
    let marker = Marker { choices, device: None };
    if !is_there(home) {
        // The default one is gone already, and others stay beside it: the marker needs a place all the same.
        let _ = make_private_dir(home);
    }
    eraser.mark(home, &marker)?;
    eraser.all(home, marker)?;
    Ok(eraser.report)
}

/// Finish the erase that [`pending`] found in `home`: the keys and files there, and beyond them only what you
/// `agreed` to, whatever the marker says by now.
pub fn finish(home: &Path, agreed: Choices, tools: &Tools) -> Result<Step<Report>, String> {
    let Some(marker) = Marker::read(home)? else { return Ok(Ok(Report::default())) };
    let mut eraser = Eraser { tools, main: home, report: Report::default() };
    Ok(eraser.go_on(home, marker, agreed).map(|()| eraser.report))
}

/// Whether there is anything of Chatty's in `home`.
pub fn anything_in(home: &Path) -> bool {
    names(home).iter().any(|name| name == KEY || name == crate::keystore::OLD_IDENTITY || is_home_file(name) || name == "inbox")
}

/// The friends whose files are in `folder`, and how many files each sent.
pub fn received_in(folder: &Path) -> Vec<(String, usize)> {
    if !is_folder(folder) {
        return vec![]; // a link: it is not followed when erasing either
    }
    let friends = names(folder).into_iter().filter(|name| is_friend(name) && is_folder(&folder.join(name)));
    friends
        .map(|name| (files_in(&folder.join(&name)).len(), name))
        .filter(|(count, _)| *count > 0)
        .map(|(count, name)| (name, count))
        .collect()
}

/// In a home that a Chatty has open: locked, by each that uses it together with the others, by an
/// erase alone.
const IN_USE: &str = "open.lock";

/// A home is in use for as long as this lives, so that nobody starts to erase it; or nobody else
/// uses it, so that it can be erased. (A Chatty that went on would write its files again.)
pub struct InUse(File);

impl InUse {
    /// None: it is being erased.
    pub fn share(home: &Path) -> std::io::Result<Option<InUse>> {
        Self::lock(home, File::try_lock_shared)
    }

    /// None: a Chatty has it open.
    pub fn alone(home: &Path) -> std::io::Result<Option<InUse>> {
        Self::lock(home, File::try_lock)
    }

    fn lock(home: &Path, how: impl Fn(&File) -> Result<(), TryLockError>) -> std::io::Result<Option<InUse>> {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false);
        no_follow(&mut options);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(home.join(IN_USE))?;
        match how(&file) {
            Ok(()) => Ok(Some(InUse(file))),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }
}

impl Drop for InUse {
    fn drop(&mut self) {
        let _ = self.0.unlock(); // Windows does it only "eventually" for a closed file
    }
}

/// The homes that an erase of `home` takes: with `all`, those of your other profiles too.
pub fn homes(home: &Path, all: bool) -> std::io::Result<Vec<PathBuf>> {
    let mut homes = vec![home.to_path_buf()];
    if all {
        homes.extend(profile_homes(home)?);
    }
    Ok(homes)
}

/// Keep every Chatty out of `homes`. Err: which one has one open.
pub fn alone(homes: &[PathBuf]) -> Result<Vec<InUse>, String> {
    let mut held = Vec::new();
    for home in homes.iter().filter(|home| anything_in(home)) {
        match InUse::alone(home) {
            Ok(Some(lock)) => held.push(lock),
            Ok(None) => return Err(format!("Chatty is open in {}. Close it first, then run this again", home.display())),
            // A folder in which nothing can be locked must not keep your key from being erased.
            Err(_) => {}
        }
    }
    Ok(held)
}

struct Eraser<'a> {
    tools: &'a Tools<'a>,
    /// The home that was opened. It alone may be a link to a folder, as when it was moved to another disk.
    main: &'a Path,
    report: Report,
}

impl Eraser<'_> {
    /// A folder that Chatty's files are in, whether a link leads to it or not.
    fn holds_ours(&self, folder: &Path) -> bool {
        is_folder(folder) || (folder == self.main && folder.is_dir())
    }

    fn step(&self) -> Step {
        if (self.tools.power)() {
            Ok(())
        } else {
            Err(Cut)
        }
    }

    /// If it cannot be written (a full disk, say), the erase goes on without it.
    fn mark(&mut self, home: &Path, marker: &Marker) -> Step {
        self.step()?;
        if let Err(e) = write_private(&home.join(MARKER), &marker.encode()) {
            let home = home.display();
            self.report
                .notes
                .push(format!("{MARKER} could not be written into {home} ({e}): had this been cut short, nothing would have finished it"));
        }
        Ok(())
    }

    fn go_on(&mut self, home: &Path, mut marker: Marker, agreed: Choices) -> Step {
        if marker.choices != agreed {
            if marker.choices.all && !agreed.all {
                // They have markers too. One whose key is gone already is finished, as nothing opens it any more.
                for other in profile_homes(home).unwrap_or_default().iter().filter(|other| is_there(&other.join(KEY))) {
                    self.remove(&other.join(MARKER), false)?;
                }
            }
            marker.choices = agreed;
            self.mark(home, &marker)?;
        }
        self.all(home, marker)
    }

    fn all(&mut self, main: &Path, marker: Marker) -> Step {
        let choices = marker.choices.clone();
        let mut homes = vec![(main.to_path_buf(), marker)];
        if choices.all {
            match profile_homes(main) {
                Ok(profiles) => {
                    for home in profiles {
                        // One that has a marker may know of a secret that is left.
                        let device = Marker::read(&home).ok().flatten().and_then(|marker| marker.device);
                        let marker = Marker { choices: Choices { all: false, program: false, ..choices.clone() }, device };
                        self.mark(&home, &marker)?;
                        homes.push((home, marker));
                    }
                }
                Err(e) => self.report.unfinished.push(format!("your other profiles: {e}")),
            }
        }
        // Every key before any other file.
        for (home, marker) in &mut homes {
            self.keys(home, marker)?;
        }
        for (home, marker) in &homes {
            self.files(home, &marker.choices)?;
        }
        self.step()?;
        if let Err(e) = (self.tools.containers)() {
            self.report.unfinished.push(e);
        }
        if choices.program {
            self.program()?;
        }
        if !self.report.unfinished.is_empty() {
            return Ok(()); // all markers stay
        }
        for (home, _) in homes.iter().rev() {
            self.unmark(home)?;
        }
        Ok(())
    }

    /// The last of a home: its marker, and the folder if nothing else is in it.
    fn unmark(&mut self, home: &Path) -> Step {
        if !profiles::is_profile(home) {
            self.profiles_folder(&home.join(profiles::BEFORE))?;
            if let Some(folder) = profiles::folder(home) {
                self.profiles_folder(&folder)?;
            }
        }
        self.remove(&home.join(format!("{MARKER}.tmp")), false)?;
        self.remove(&home.join(MARKER), false)?;
        self.sync(home);
        self.remove_folder(home)?;
        if self.holds_ours(home) && !is_folder(home) {
            self.report.kept.push(format!("{} (a link, and the folder it leads to)", home.display()));
        }
        if let Some(folder) = home.parent().filter(|_| profiles::is_profile(home)) {
            self.profiles_folder(folder)?;
        }
        Ok(())
    }

    /// The folder of all profiles, if none is in it any more.
    fn profiles_folder(&mut self, folder: &Path) -> Step {
        const OURS: [&str; 2] = [profiles::MOVING, profiles::MARK];
        let names = if is_folder(folder) { names(folder) } else { vec![] };
        if names.iter().all(|name| OURS.contains(&name.as_str())) {
            for name in names {
                self.remove(&folder.join(name), false)?;
            }
        }
        self.remove_folder(folder)
    }

    // --- what opens everything else ---

    fn keys(&mut self, home: &Path, marker: &mut Marker) -> Step {
        let store = (self.tools.store)(home);
        let named = match store.device_name() {
            Ok(named) => named,
            Err(e) => {
                self.report.notes.push(format!("whether your keyring holds a secret for {KEY} could not be told: {e}"));
                None
            }
        };
        for name in named.into_iter().chain(marker.device.clone()) {
            self.step()?;
            match store.forget_device(&name) {
                Ok(true) => {}
                Ok(false) => self.report.notes.push(format!(
                    "no OS keyring is here now, so the secret it held for your key may still be in it. It opens nothing without {KEY}"
                )),
                Err(e) => {
                    // The file that names it goes now, and must: so the name goes into the marker.
                    if marker.device.as_ref() != Some(&name) {
                        marker.device = Some(name);
                        self.mark(home, marker)?;
                    }
                    self.report.unfinished.push(format!("your key's secret: {e}"));
                }
            }
        }
        self.remove(&home.join(KEY), true)?;
        self.remove(&home.join(format!("{KEY}.tmp")), true)?;
        self.remove(&home.join(crate::keystore::OLD_IDENTITY), true)?;
        self.sync(home);
        self.step()?;
        match store.forget_anchor() {
            Ok(true) => {}
            Ok(false) => self.report.notes.push(
                "your OS keyring may still have an entry of chatty-store-anchor named identity: and your public key. It holds a \
                 number and a checksum, no secret"
                    .into(),
            ),
            Err(e) => self.report.unfinished.push(e.to_string()),
        }
        Ok(())
    }

    // --- the rest ---

    fn files(&mut self, home: &Path, choices: &Choices) -> Step {
        let inbox = home.join("inbox");
        let (onion, tor) = (inbox.join("onion"), inbox.join("tor"));
        if is_folder(&inbox) {
            #[cfg(target_os = "linux")]
            for folder in [onion.join(tor_auth::AUTHORIZED), tor.join(tor_auth::FRIENDS)] {
                for link in names(&folder).into_iter().map(|name| folder.join(name)).filter(|path| tor_auth::is_link_for_tor(path)) {
                    self.step()?;
                    let _ = fs::remove_file(link);
                }
            }
            self.sweep(&onion.join(tor_auth::AUTHORIZED), tor_auth::is_authorized_file)?;
            self.sweep(&tor.join(tor_auth::FRIENDS), tor_auth::is_friend_file)?;
            self.sweep(&onion, is_onion_file)?;
            for (folder, is_own) in [("keys", (|_| false) as fn(&str) -> bool), ("diff-cache", is_number), ("pt_state", is_transport_file)]
            {
                self.sweep(&tor.join(folder), is_own)?;
            }
            for name in names(&tor).into_iter().filter(|name| crate::tor::is_socket_file(name)) {
                self.remove_socket(&tor.join(name))?;
            }
            self.sweep(&tor, is_tor_file)?;
            self.sweep(&inbox, |name| is_bridges_file(name) || (name.contains('.') && crate::tls::is_relay_file(name)))?;
        }
        if let Err(e) = fs::read_dir(home) {
            self.report.unfinished.push(format!("{}: {e}", home.display()));
        }
        let received = (self.tools.received)(home);
        self.received(&received, choices)?;
        self.sweep(home, is_home_file)?;
        for folder in [home, &inbox, &onion, &tor] {
            self.name_what_is_left(folder, &[home, &inbox, &onion, &tor, &received]);
        }
        let beside = profiles::folder(home).filter(|folder| !profiles::is_profile(home) && is_folder(folder));
        if let Some(folder) = beside.filter(|_| home == self.main && !choices.all) {
            self.report.kept.push(format!("{} (your other profiles: 'chatty wipe --all' erases them too)", folder.display()));
        }
        Ok(())
    }

    fn received(&mut self, folder: &Path, choices: &Choices) -> Step {
        if !is_folder(folder) {
            if is_there(folder) {
                self.report.kept.push(format!("{} (a link: the files you received there were not erased)", folder.display()));
            }
            return Ok(());
        }
        for friend in &choices.received {
            self.sweep(&folder.join(friend), |_| true)?;
        }
        if !choices.received.is_empty() {
            self.sweep(folder, crate::files::is_part_name)?;
        }
        // (every chat makes it, and this takes away only an empty one)
        let _ = fs::remove_dir(folder);
        if is_there(folder) {
            self.report.kept.push(format!("{} (files you received, and what else is there)", folder.display()));
        }
        Ok(())
    }

    /// Everything in Chatty's own `folders` that is not one of them.
    fn name_what_is_left(&mut self, folder: &Path, folders: &[&Path]) {
        if !self.holds_ours(folder) {
            return;
        }
        for name in names(folder) {
            let path = folder.join(&name);
            let own = name == MARKER || (folders.contains(&path.as_path()) && is_folder(&path));
            if own || self.report.unfinished.iter().any(|line| line.starts_with(&*path.to_string_lossy())) {
                continue;
            }
            let what = match fs::symlink_metadata(&path) {
                Ok(info) if info.file_type().is_symlink() => " (a link: it was not followed)",
                Ok(info) if info.is_dir() && name == profiles::BEFORE => " (your other profiles: 'chatty wipe --all' erases them too)",
                Ok(info) if info.is_dir() => " (a folder)",
                _ => " (not Chatty's)",
            };
            self.report.kept.push(format!("{}{what}", path.display()));
        }
    }

    // --- the program ---

    fn program(&mut self) -> Step {
        let Some(Installed { place, data, locked }) = self.tools.installed.clone() else {
            self.report.notes.push("this system does not say where the program is: delete it yourself".into());
            return Ok(());
        };
        if let Some(locked) = locked {
            // Without the link to it you could not undo that any more.
            self.report.kept.push(format!(
                "the program, {}: only an administrator can change it. Run 'chatty guard remove' if the kernel guard is on, then \
                 'chatty guard lock --undo', then 'chatty wipe --program'",
                locked.display()
            ));
            return Ok(());
        }
        let tor = data.join("tor");
        for version in names(&tor).into_iter().filter(|name| is_tor_version(name)) {
            self.remove_tree(&tor.join(version))?;
        }
        self.remove_folder(&tor)?;
        // Cargo leaves this file in the folders it builds in.
        let build = data.join("build");
        if build.join("CACHEDIR.TAG").is_file() {
            self.remove_tree(&build)?;
        }
        self.remove(&data.join("protection-asked"), false)?;
        self.remove(&place.entry, false)?;
        if !is_there(&place.program) {
            self.report.notes.push(format!("no program is in {}: if you run it from elsewhere, delete it there", place.program.display()));
        } else if !fs::symlink_metadata(&place.program).is_ok_and(|info| info.is_file()) {
            self.report.kept.push(format!("{} (not Chatty's program, but a link or a folder)", place.program.display()));
        } else {
            self.step()?;
            if let Err(e) = fs::remove_file(&place.program) {
                // Not unfinished: Windows deletes no program that runs, and the next start would be one.
                self.report
                    .kept
                    .push(format!("{}: a program cannot delete itself here ({e}). Close Chatty, then delete it", place.program.display()));
            }
        }
        self.report.notes.push(
            if cfg!(windows) {
                "the name of Chatty's program folder stays in your PATH setting, where it does nothing"
            } else {
                "if the installer added a line to your shell's startup file, that stays"
            }
            .into(),
        );
        if cfg!(windows) {
            if let Some(bin) = place.program.parent() {
                self.remove_folder(bin)?;
            }
        }
        self.remove_folder(&data)
    }

    // --- one at a time ---

    /// Remove the regular files in `folder` with a name that `is_own`, then the folder if it is empty.
    fn sweep(&mut self, folder: &Path, is_own: impl Fn(&str) -> bool) -> Step {
        if !self.holds_ours(folder) {
            return Ok(());
        }
        if let Err(e) = fs::read_dir(folder) {
            // Not an empty one: what is in it cannot be seen.
            self.report.unfinished.push(format!("{}: {e}", folder.display()));
            return Ok(());
        }
        for name in names(folder).into_iter().filter(|name| is_own(name)) {
            let secret = name.trim_end_matches(".tmp").ends_with(".key")
                || name.starts_with("hs_ed25519_secret_key")
                || tor_auth::is_friend_file(&name);
            self.remove(&folder.join(name), secret)?;
        }
        self.sync(folder);
        self.remove_folder(folder)
    }

    /// Remove `path` if it is a regular file: a link or a folder with that name is not Chatty's.
    /// What was `secret` in it is overwritten first, as far as the disk goes along with that.
    fn remove(&mut self, path: &Path, secret: bool) -> Step {
        if !fs::symlink_metadata(path).is_ok_and(|info| info.is_file()) {
            return Ok(());
        }
        if secret {
            self.step()?;
            let _ = overwrite(path); // it is removed in any case
        }
        self.step()?;
        match fs::remove_file(path) {
            Err(e) if e.kind() != ErrorKind::NotFound => self.report.unfinished.push(format!("{}: {e}", path.display())),
            _ => {}
        }
        Ok(())
    }

    /// Remove a socket file, where Tor and Chatty met. Nothing was ever written to it.
    fn remove_socket(&mut self, path: &Path) -> Step {
        #[cfg(unix)]
        if fs::symlink_metadata(path).is_ok_and(|info| std::os::unix::fs::FileTypeExt::is_socket(&info.file_type())) {
            self.step()?;
            let _ = fs::remove_file(path);
        }
        let _ = path;
        Ok(())
    }

    /// Only an empty one: what is in it otherwise is not Chatty's.
    fn remove_folder(&mut self, folder: &Path) -> Step {
        if is_folder(folder) && names(folder).is_empty() {
            self.step()?;
            let _ = fs::remove_dir(folder);
        }
        Ok(())
    }

    /// A folder that is Chatty's with all that is in it. (Links in it are removed, not followed.)
    fn remove_tree(&mut self, folder: &Path) -> Step {
        if is_folder(folder) {
            self.step()?;
            if let Err(e) = fs::remove_dir_all(folder) {
                self.report.unfinished.push(format!("{}: {e}", folder.display()));
            }
        }
        Ok(())
    }

    /// What was removed from `folder` stays removed after a power cut.
    fn sync(&self, folder: &Path) {
        if self.holds_ours(folder) {
            let _ = sync_parent(&folder.join(MARKER));
        }
    }
}

pub(crate) fn overwrite(path: &Path) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    no_follow(&mut options);
    overwrite_open(options.open(path)?)
}

/// The same for a file that is open to be written, from its start.
pub(crate) fn overwrite_open(mut file: File) -> std::io::Result<()> {
    let info = file.metadata()?;
    if !info.is_file() {
        return Err(ErrorKind::InvalidInput.into());
    }
    // Key files are small; the zeros need not be random, as no one reads through one layer of them.
    file.write_all(&vec![0; info.len().min(1 << 20) as usize])?;
    file.sync_all()
}

/// A folder, and not a link to one.
fn is_folder(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|info| info.is_dir())
}

/// The names in `folder`, in order. One that is not text gets characters that are in no name of Chatty's.
fn names(folder: &Path) -> Vec<String> {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();
    let mut names: Vec<String> = entries.map(|entry| entry.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

fn files_in(folder: &Path) -> Vec<String> {
    names(folder).into_iter().filter(|name| fs::symlink_metadata(folder.join(name)).is_ok_and(|info| info.is_file())).collect()
}

// --- Chatty's own names --------------------------------------------------------------------

fn is_friend(name: &str) -> bool {
    crate::protocol::check_username("name", name).is_ok()
}

fn is_number(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())
}

/// (You write bridges.txt yourself, but for Chatty, and it says how you reach Tor.)
fn is_bridges_file(name: &str) -> bool {
    name == crate::bridges::FILE || name == "old-bridges.txt"
}

/// In your Chatty folder, apart from the key.
fn is_home_file(name: &str) -> bool {
    const FILES: [&str; 8] =
        ["store.json", "store.last", "store.lock", IN_USE, "online.lock", "not-watching", "tie-asked", crate::integrity::note::FILE];
    // What an earlier setup left: store.json.old1
    let old = |name: &str| name.rsplit_once(".old").is_some_and(|(of, n)| ["store.json", "store.last"].contains(&of) && is_number(n));
    FILES.contains(&name.strip_suffix(".tmp").unwrap_or(name)) || old(name) || is_bridges_file(name)
}

/// In the folder of your address on Tor.
fn is_onion_file(name: &str) -> bool {
    ["hostname", "hs_ed25519_public_key", "hs_ed25519_secret_key"].contains(&name.strip_suffix(".tmp").unwrap_or(name))
}

/// In Tor's data folder, which Tor makes and nobody else uses.
fn is_tor_file(name: &str) -> bool {
    const FILES: [&str; 5] = ["lock", "state", "router-stability", "control_auth_cookie", "sr-state"];
    const STARTS: [&str; 5] = ["cached-", "unverified-", "key-pinning-", "defaults-", "state."];
    FILES.contains(&name) || STARTS.iter().any(|start| name.starts_with(start))
}

/// What the program that disguises connections to bridges keeps.
fn is_transport_file(name: &str) -> bool {
    ["lyrebird.log", "obfs4_state.json", "obfs4_bridgeline.txt", "conjure.log", "snowflake.log"].contains(&name)
}

/// A Tor that Chatty downloaded, or was unpacking: see `tor_bundle`.
fn is_tor_version(name: &str) -> bool {
    let version = name.starts_with(|c: char| c.is_ascii_digit()) && name.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    version || name.starts_with(".new-") || name.starts_with(".old-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::{MemoryAnchor, NullAnchor};
    use crate::vault::{DeviceKeeper, MemoryKeeper};
    use std::cell::Cell;
    use std::collections::BTreeSet;

    /// The cheapest scrypt allowed.
    const LOG_N: u8 = 14;

    /// A computer in a folder of the test's own, with a keyring in memory.
    struct Computer {
        dir: tempfile::TempDir,
        keeper: MemoryKeeper,
        anchor: MemoryAnchor,
    }

    fn put(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    impl Computer {
        /// With every kind of file that Chatty leaves, a second profile, and a stranger's files among them.
        fn new() -> Computer {
            let this = Computer { dir: tempfile::tempdir().unwrap(), keeper: MemoryKeeper::default(), anchor: MemoryAnchor::default() };
            for home in [this.home(), this.profile()] {
                let anchor: Box<dyn crate::keystore::RollbackAnchor> =
                    if home == this.home() { Box::new(this.anchor.clone()) } else { Box::new(NullAnchor) };
                let store = KeyStore::with_anchor(&home, anchor).with_keeper(Box::new(this.keeper.clone())).with_kdf_cost(LOG_N);
                let (device, _) = store.new_device().unwrap();
                store.create_tied("alice", b"pw", Some(&device)).unwrap();
                for name in OURS {
                    if !home.join(name).exists() {
                        put(&home.join(name), "ours");
                    }
                }
            }
            for name in ["bob/photo.jpg", "bob/.chatty-a1B2c3.part", "carol/list.txt"] {
                put(&this.received().join(name), "from a friend");
            }
            put(&this.profile().join("received/bob/work.pdf"), "from a friend");
            put(&this.root().join("home-profiles").join(profiles::MARK), "");
            for name in PROGRAM {
                put(&this.root().join(name), "program");
            }
            for name in this.foreign() {
                put(&name, "not ours");
            }
            #[cfg(unix)]
            for (link, to) in this.links() {
                fs::create_dir_all(link.parent().unwrap()).unwrap();
                let _ = fs::remove_file(&link);
                std::os::unix::fs::symlink(to, link).unwrap();
            }
            this
        }

        fn root(&self) -> &Path {
            self.dir.path()
        }
        fn home(&self) -> PathBuf {
            self.root().join("home")
        }
        fn profile(&self) -> PathBuf {
            self.root().join("home-profiles").join("work")
        }
        fn received_of(&self, home: &Path) -> PathBuf {
            if home == self.home() {
                self.received()
            } else {
                home.join("received")
            }
        }
        fn received(&self) -> PathBuf {
            self.root().join("Downloads").join("chatty")
        }

        /// Files of the user, or of another program, in Chatty's folders. They always stay.
        fn foreign(&self) -> Vec<PathBuf> {
            let (home, received) = (self.home(), self.received());
            let mut all: Vec<PathBuf> = [
                "notes.txt",
                "store.json.backup",
                "store.json.old",
                "Identity.key.txt",
                "inbox/my.txt",
                "inbox/server.key",
                "inbox/onion/mine",
                "inbox/onion/authorized_clients/bob.auth",
                "inbox/tor/friends/bob.auth_private",
                "inbox/tor/mine",
                "inbox/tor/keys/mine",
                "identity/key",
            ]
            .map(|name| home.join(name))
            .into();
            all.extend(["thesis.pdf", "bob/holiday/day1.jpg", "My Files/a.txt"].map(|name| received.join(name)));
            all.extend(
                ["outside/secret.txt", "outside/folder/hostname", "bin/other", "data/mine", "data/tor/mine"]
                    .map(|name| self.root().join(name)),
            );
            all
        }

        /// Links with names of Chatty's own, to what is not.
        fn links(&self) -> Vec<(PathBuf, PathBuf)> {
            let outside = self.root().join("outside");
            vec![
                (self.home().join("store.last.old7"), outside.join("secret.txt")),
                (self.home().join("inbox/direct.key"), outside.join("secret.txt")),
                (self.home().join("inbox/tor/diff-cache"), outside.join("folder")),
                (self.received().join("dave"), outside.join("folder")),
                (self.received().join("bob/link"), outside.join("secret.txt")),
            ]
        }

        fn store(&self, home: &Path) -> KeyStore {
            let anchor: Box<dyn crate::keystore::RollbackAnchor> =
                if home == self.home() { Box::new(self.anchor.clone()) } else { Box::new(NullAnchor) };
            KeyStore::with_anchor(home, anchor).with_keeper(Box::new(self.keeper.clone()))
        }

        /// Run `work` with power for `steps` steps; how many it took.
        fn with_power<T>(&self, steps: usize, work: impl FnOnce(&Tools) -> T) -> (T, usize) {
            let used = Cell::new(0);
            let power = || {
                used.set(used.get() + 1);
                used.get() <= steps
            };
            let store = |home: &Path| self.store(home);
            let received = |home: &Path| self.received_of(home);
            let place = Place { program: self.root().join("bin/chatty"), entry: self.root().join("menu/chatty.desktop") };
            let installed = Some(Installed { place, data: self.root().join("data"), locked: None });
            let result = work(&Tools { store: &store, received: &received, installed, containers: &|| Ok(()), power: &power });
            (result, used.get())
        }

        fn files(&self) -> BTreeSet<String> {
            fn add(folder: &Path, root: &Path, all: &mut BTreeSet<String>) {
                for name in names(folder) {
                    let path = folder.join(name);
                    if is_folder(&path) {
                        add(&path, root, all);
                    } else {
                        all.insert(path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/"));
                    }
                }
            }
            let mut all = BTreeSet::new();
            add(self.root(), self.root(), &mut all);
            all
        }

        /// What is not Chatty's is all there, as it was.
        fn check_foreign(&self, when: &str) {
            for path in self.foreign() {
                assert_eq!(fs::read_to_string(&path).ok().as_deref(), Some("not ours"), "{} {when}", path.display());
            }
            #[cfg(unix)]
            for (link, _) in self.links() {
                assert!(fs::symlink_metadata(&link).is_ok_and(|info| info.is_symlink()), "{} {when}", link.display());
            }
        }

        fn names_of_foreign(&self) -> BTreeSet<String> {
            let mut all: Vec<PathBuf> = self.foreign();
            if cfg!(unix) {
                all.extend(self.links().into_iter().map(|(link, _)| link));
            }
            all.iter().map(|path| path.strip_prefix(self.root()).unwrap().to_string_lossy().replace('\\', "/")).collect()
        }
    }

    /// In a home, apart from what the store makes itself.
    const OURS: &[&str] = &[
        "store.json",
        "store.last",
        "store.lock",
        "open.lock",
        "online.lock",
        "store.json.old1",
        "store.last.old2",
        "store.json.tmp",
        "identity.key.tmp",
        "identity.key.old",
        "attack-note",
        "not-watching",
        "tie-asked",
        "bridges.txt",
        "old-bridges.txt",
        "inbox/direct.crt",
        "inbox/relay.key",
        "inbox/onion-0123456789abcdef.key",
        "inbox/bridges.txt",
        "inbox/onion/hostname",
        "inbox/onion/hs_ed25519_secret_key",
        "inbox/onion/hs_ed25519_public_key",
        "inbox/onion/authorized_clients/nobody.auth",
        "inbox/onion/authorized_clients/12.auth",
        "inbox/tor/friends/0.auth_private",
        "inbox/tor/state",
        "inbox/tor/lock",
        "inbox/tor/cached-certs",
        "inbox/tor/cached-microdescs.new",
        "inbox/tor/pt_state/lyrebird.log",
    ];
    const PROGRAM: &[&str] = &[
        "bin/chatty",
        "menu/chatty.desktop",
        "data/protection-asked",
        "data/tor/16.0.4/tor/tor",
        "data/build/CACHEDIR.TAG",
        "data/build/release/chatty",
    ];

    fn everything() -> Choices {
        Choices { all: true, received: vec!["bob".into(), "carol".into(), "dave".into()], program: true }
    }

    #[test]
    fn all_of_chattys_goes_and_nothing_else() {
        let here = Computer::new();
        #[cfg(target_os = "linux")]
        {
            // Left by a Chatty that was killed: where it met Tor, and a link that led Tor to a friend's key.
            let tor = here.home().join("inbox/tor");
            for name in ["socks.sock", "inbox.sock"] {
                std::os::unix::net::UnixListener::bind(tor.join(name)).unwrap();
            }
            std::os::unix::fs::symlink("/proc/self/fd/9", tor.join("friends/1.auth_private")).unwrap();
        }
        let (report, _) = here.with_power(usize::MAX, |tools| start(&here.home(), everything(), tools).unwrap());
        assert_eq!(report.unfinished, Vec::<String>::new());
        here.check_foreign("after the erase");
        assert_eq!(here.files(), here.names_of_foreign());
        assert!(here.keeper.0.lock().unwrap().is_empty() && here.anchor.0.lock().unwrap().is_none(), "the keyring forgot it all");
        assert!(!here.profile().exists() && !here.root().join("home-profiles").exists());
        // What stayed in Chatty's own folders is named.
        let kept = report.kept.join("\n");
        for name in ["notes.txt", "server.key", "store.json.backup"] {
            assert!(kept.contains(name), "{name} in {kept}");
        }
        assert!(cfg!(windows) || kept.contains("store.last.old7 (a link"), "{kept}");
        assert_eq!(pending(&here.home()), Ok(None));
    }

    /// As when somebody moved it to another disk. The same for received files, which then stay, and are named.
    #[cfg(unix)]
    #[test]
    fn a_home_behind_a_link_is_erased_like_any_other() {
        let here = Computer::new();
        for (folder, moved) in [(here.home(), "disk"), (here.received(), "files")] {
            fs::rename(&folder, here.root().join(moved)).unwrap();
            std::os::unix::fs::symlink(here.root().join(moved), &folder).unwrap();
        }
        assert!(received_in(&here.received()).is_empty(), "not offered");
        let (report, steps) = here.with_power(usize::MAX, |tools| start(&here.home(), everything(), tools).unwrap());
        assert!(report.unfinished.is_empty(), "{report}");
        let disk = here.root().join("disk");
        for name in OURS.iter().chain(&[KEY, MARKER]) {
            assert!(!fs::symlink_metadata(disk.join(name)).is_ok_and(|info| info.is_file()), "{name}");
        }
        assert_eq!(fs::read_to_string(disk.join("notes.txt")).unwrap(), "not ours");
        assert!(here.root().join("files/bob/photo.jpg").exists());
        let kept = report.kept.join("\n");
        assert!(kept.contains("notes.txt") && kept.contains("chatty (a link: the files you received"), "{kept}");
        assert!(steps > OURS.len());
    }

    #[test]
    fn whichever_profile_is_started_finishes_the_erase_of_another() {
        let here = Computer::new();
        let (cut, _) = here.with_power(3, |tools| start(&here.profile(), Choices::default(), tools));
        assert_eq!(cut, Err(Cut));
        assert_eq!(pending(&here.home()), Ok(Some(here.profile())));
        let (report, _) = here.with_power(usize::MAX, |tools| finish(&here.profile(), Choices::default(), tools));
        assert!(report.unwrap().unwrap().unfinished.is_empty());
        assert_eq!(pending(&here.home()), Ok(None));
        assert!(!here.profile().join(KEY).exists() && here.home().join(KEY).exists());
    }

    /// Of two profiles, one is still in the default one's home.
    #[test]
    fn an_erase_half_way_through_a_move_leaves_no_keys() {
        let half_moved = || {
            let here = Computer::new();
            let late = here.home().join("profiles").join("late");
            let store = here.store(&late).with_kdf_cost(LOG_N);
            let (device, _) = store.new_device().unwrap();
            store.create_tied("heron", b"pw", Some(&device)).unwrap();
            put(&here.home().join("profiles").join(profiles::MOVING), "");
            (here, late)
        };
        let choices = || Choices { all: true, ..Choices::default() };
        let (here, _) = half_moved();
        let (_, steps) = here.with_power(usize::MAX, |tools| start(&here.home(), choices(), tools).unwrap());
        for cut in 1..=steps {
            let (here, late) = half_moved();
            let _ = here.with_power(cut, |tools| start(&here.home(), choices(), tools));
            // The next start moves nothing before the erase is done.
            if let Some(home) = pending(&here.home()).unwrap() {
                assert!(profiles::move_beside(&here.home()).is_empty(), "{cut}");
                let (report, _) = here.with_power(usize::MAX, |tools| finish(&home, chosen(&home).unwrap(), tools).unwrap());
                assert!(report.unwrap().unfinished.is_empty(), "{cut}");
            }
            for home in [here.home(), here.profile(), late] {
                assert!(!is_there(&home.join(KEY)) && !is_there(&home.join("store.json")), "{} {cut}", home.display());
            }
            assert!(here.keeper.0.lock().unwrap().is_empty(), "{cut}");
            assert!(!is_there(&here.home().join("profiles")), "{cut}");
        }
    }

    #[test]
    fn the_others_are_erased_after_the_default_one_is_gone() {
        let here = Computer::new();
        fs::remove_dir_all(here.home()).unwrap();
        let (report, _) = here.with_power(usize::MAX, |tools| {
            start(&here.home(), Choices { all: true, received: vec!["bob".into()], program: false }, tools).unwrap()
        });
        assert!(report.unfinished.is_empty() && report.notes.is_empty(), "{report}");
        assert!(!here.home().exists() && !here.root().join("home-profiles").exists());
    }

    /// Wherever that home is, and wherever its profiles are.
    #[test]
    fn an_erase_of_all_finds_the_profiles_of_a_home_in_a_folder_called_like_one_of_profiles() {
        let here = Computer::new();
        let home = here.root().join("my-profiles").join("chatty");
        let (late, moved) = (home.join("profiles").join("late"), here.root().join("my-profiles").join("chatty-profiles"));
        for home in [&home, &late, &moved.join("work")] {
            put(&home.join(KEY), "x");
        }
        put(&moved.join(profiles::MARK), "");
        let (report, _) = here.with_power(usize::MAX, |tools| start(&home, Choices { all: true, ..Choices::default() }, tools).unwrap());
        assert!(report.unfinished.is_empty() && !here.root().join("my-profiles").join("chatty").exists() && !moved.exists(), "{report}");
        assert!(here.home().join(KEY).exists() && here.profile().join(KEY).exists(), "another home's");
    }

    #[test]
    fn a_home_with_only_chattys_files_goes_too() {
        let here = Computer::new();
        let (report, _) = here.with_power(usize::MAX, |tools| {
            start(&here.profile(), Choices { received: vec!["bob".into()], ..Choices::default() }, tools).unwrap()
        });
        assert!(report.unfinished.is_empty() && !here.profile().exists(), "{report}");
        assert!(here.home().join(KEY).exists(), "the others stay");
        assert_eq!(here.keeper.0.lock().unwrap().len(), 1, "and their secrets");
    }

    #[test]
    fn received_files_the_program_and_other_profiles_stay_unless_you_say_so() {
        let here = Computer::new();
        let before = here.files();
        let (report, _) = here.with_power(usize::MAX, |tools| start(&here.home(), Choices::default(), tools).unwrap());
        let after = here.files();
        for file in before
            .iter()
            .filter(|file| file.starts_with("Downloads") || file.starts_with("home-profiles") || PROGRAM.contains(&file.as_str()))
        {
            assert!(after.contains(file), "{file} went");
        }
        assert!(!here.home().join(KEY).exists() && !here.home().join("store.json").exists());
        let kept = report.kept.join("\n");
        assert!(kept.contains("chatty wipe --all") && kept.contains("files you received"), "{kept}");
    }

    /// The power goes after every single step, and again after every step of finishing the job.
    #[test]
    fn a_power_cut_at_any_step_is_finished_at_the_next_start() {
        let whole = Computer::new();
        let (_, steps) = whole.with_power(usize::MAX, |tools| start(&whole.home(), everything(), tools).unwrap());
        let done = whole.files();
        assert!(steps > 60, "{steps} steps");
        for cut in 0..steps {
            let when = format!("with the power gone after step {cut} of {steps}");
            let here = Computer::new();
            let before = here.files();
            let (result, _) = here.with_power(cut, |tools| start(&here.home(), everything(), tools));
            assert_eq!(result, Err(Cut), "{when}");
            here.check_foreign(&when);
            let left = here.files();
            if cut == 0 {
                assert_eq!(left, before, "nothing was written down, so nothing is gone");
                assert_eq!(pending(&here.home()), Ok(None));
                continue;
            }
            let key_there = [here.home(), here.profile()].iter().any(|home| home.join(KEY).exists());
            if key_there {
                let gone: Vec<_> = before.difference(&left).filter(|name| !name.contains(KEY)).collect();
                assert!(gone.is_empty(), "{gone:?} went before the keys {when}");
            }
            let Some(home) = pending(&here.home()).unwrap() else {
                // Only the last marker's own folder can be left.
                assert_eq!(left, done, "{when}");
                continue;
            };
            assert_eq!(home, here.home());
            if here.profile().exists() {
                assert!(pending(&here.profile()).unwrap().is_some(), "a profile opened first is not used either, {when}");
            }
            // Finishing it is cut short too, a little further each time.
            let mut power = 1 + cut % 3;
            while let Ok(Some(home)) = pending(&here.home()) {
                let (result, _) = here.with_power(power, |tools| finish(&home, chosen(&home).unwrap(), tools).unwrap());
                here.check_foreign(&when);
                if let Ok(report) = result {
                    assert!(report.unfinished.is_empty(), "{report} {when}");
                }
                power += 1 + cut % 3;
            }
            assert_eq!(here.files(), done, "{when}");
            assert!(here.keeper.0.lock().unwrap().is_empty() && here.anchor.0.lock().unwrap().is_none(), "{when}");
        }
    }

    #[test]
    fn a_key_is_overwritten_before_it_goes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KEY);
        fs::write(&path, "very secret").unwrap();
        overwrite(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), [0; 11]);
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            fs::write(&path, "very secret").unwrap();
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(overwrite(&link).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"very secret");
        }
    }

    /// A keyring that is locked.
    #[derive(Clone)]
    struct Locked(MemoryKeeper, std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl DeviceKeeper for Locked {
        fn get(&self, name: &str) -> Result<Option<crate::crypto::DeviceSecret>, crate::keystore::KeyStoreError> {
            self.0.get(name)
        }
        fn set(&self, name: &str, secret: &crate::crypto::DeviceSecret) -> Result<(), crate::keystore::KeyStoreError> {
            self.0.set(name, secret)
        }
        fn forget(&self, name: &str) -> Result<(), crate::keystore::KeyStoreError> {
            if self.1.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(crate::keystore::KeyStoreError::refused("the keyring is locked"));
            }
            self.0.forget(name)
        }
    }

    #[test]
    fn a_locked_keyring_does_not_save_the_key_and_is_asked_again() {
        let here = Computer::new();
        let locked = Locked(here.keeper.clone(), std::sync::Arc::new(true.into()));
        let store = |home: &Path| KeyStore::with_anchor(home, Box::new(NullAnchor)).with_keeper(Box::new(locked.clone()));
        let received = |home: &Path| here.received_of(home);
        let tools = Tools { store: &store, received: &received, installed: None, containers: &|| Ok(()), power: &|| true };
        let report = start(&here.profile(), Choices::default(), &tools).unwrap();
        assert!(report.unfinished.iter().any(|line| line.contains("the keyring is locked")), "{report}");
        assert!(!here.profile().join(KEY).exists() && !here.profile().join("store.json").exists());
        // Still locked at the next start, and the file that named the secret is gone.
        assert_eq!(pending(&here.profile()), Ok(Some(here.profile())));
        let go_on = || finish(&here.profile(), Choices::default(), &tools).unwrap().unwrap().unfinished;
        assert_eq!(go_on().len(), 1);
        locked.1.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(go_on().is_empty());
        assert_eq!(here.keeper.0.lock().unwrap().len(), 1, "only the other profile's");
        assert_eq!(names(&here.profile()), ["received"], "which nobody asked for");
    }

    #[test]
    fn what_the_system_keeps_for_chattys_processes_goes_or_is_asked_for_again() {
        let here = Computer::new();
        let store = |home: &Path| KeyStore::with_anchor(home, Box::new(NullAnchor)).with_keeper(Box::new(here.keeper.clone()));
        let received = |home: &Path| here.received_of(home);
        let refused = std::cell::Cell::new(true);
        let containers = || if refused.get() { Err("the container".to_owned()) } else { Ok(()) };
        let tools = Tools { store: &store, received: &received, installed: None, containers: &containers, power: &|| true };
        let report = start(&here.profile(), Choices::default(), &tools).unwrap();
        assert_eq!(report.unfinished, ["the container"]);
        refused.set(false);
        assert_eq!(finish(&here.profile(), Choices::default(), &tools).unwrap().unwrap().unfinished, [""; 0]);
        assert_eq!(pending(&here.profile()), Ok(None));
    }

    #[test]
    fn a_home_that_a_chatty_has_open_is_not_erased() {
        let here = Computer::new();
        let homes = homes(&here.home(), true).unwrap();
        assert_eq!(homes, [here.home(), here.profile()]);
        let open = InUse::share(&here.profile()).unwrap().unwrap();
        let again = InUse::share(&here.profile()).unwrap().unwrap(); // two can have it open
        assert!(alone(&homes).err().unwrap().contains("work"));
        drop(open);
        assert!(alone(&homes).is_err());
        drop(again);
        let held = alone(&homes).unwrap();
        assert!(held.len() == 2 && InUse::share(&here.home()).unwrap().is_none(), "none opens it meanwhile");
        // The files of the locks go with the others.
        assert!(here.with_power(usize::MAX, |tools| start(&here.home(), everything(), tools).unwrap()).0.unfinished.is_empty());
        assert_eq!(here.files(), here.names_of_foreign());
    }

    #[test]
    fn a_locked_program_stays_and_says_how_to_remove_it() {
        let here = Computer::new();
        let store = |home: &Path| here.store(home);
        let received = |home: &Path| here.received_of(home);
        let place = Place { program: here.root().join("bin/chatty"), entry: here.root().join("menu/chatty.desktop") };
        let installed = Some(Installed { place, data: here.root().join("data"), locked: Some("/usr/local/bin/chatty".into()) });
        let tools = Tools { store: &store, received: &received, installed, containers: &|| Ok(()), power: &|| true };
        let report = start(&here.home(), Choices { program: true, ..Choices::default() }, &tools).unwrap();
        assert!(report.kept.iter().any(|line| line.contains("chatty guard lock --undo")), "{report}");
        assert!(PROGRAM.iter().all(|name| here.root().join(name).exists()));
        assert!(!here.home().join(KEY).exists());
    }

    #[test]
    fn only_a_marker_of_chattys_own_erases_anything() {
        let marker = Marker { choices: everything(), device: Some("ab12".into()) };
        assert_eq!(Marker::parse(&marker.encode()), Some(marker.clone()));
        let good = String::from_utf8(marker.encode()).unwrap();
        for bad in [
            String::new(),
            "{}".into(),
            good.replace("wipe-v1", "wipe-v2"),
            good.replace("bob", "../bob"),
            good.replace("bob", "/etc"),
            good.replace("ab12", "ab/12"),
            good.replace("\"all\": true", "\"all\": 1"),
            good.replace("\"all\"", "\"some\""),
            good[..good.len() / 2].into(),
        ] {
            assert_ne!(bad, good);
            assert_eq!(Marker::parse(bad.as_bytes()), None, "{bad}");
            let here = Computer::new();
            fs::write(here.home().join(MARKER), &bad).unwrap();
            let before = here.files();
            let why = pending(&here.home()).unwrap_err();
            assert!(why.contains("Nothing was erased"), "{why}");
            assert!(here.with_power(usize::MAX, |tools| finish(&here.home(), everything(), tools)).0.is_err());
            assert_eq!(here.files(), before);
        }
        #[cfg(unix)]
        {
            let here = Computer::new();
            fs::write(here.root().join("planted"), marker.encode()).unwrap();
            std::os::unix::fs::symlink(here.root().join("planted"), here.home().join(MARKER)).unwrap();
            assert!(pending(&here.home()).is_err());
        }
    }

    #[test]
    fn what_nobody_agreed_to_stays_and_is_not_asked_about_again() {
        let whole = Computer::new();
        whole.with_power(usize::MAX, |tools| start(&whole.home(), Choices::default(), tools).unwrap());
        // Cut short at first once the other profile has its mark, and at last once its key is gone.
        let mut seen = BTreeSet::new();
        for cut in 2..16 {
            let here = Computer::new();
            assert_eq!(here.with_power(cut, |tools| start(&here.home(), everything(), tools)).0, Err(Cut));
            let key_there = here.profile().join(KEY).exists();
            seen.insert(key_there);
            assert!(is_there(&here.profile().join(MARKER)), "{cut}");
            assert_eq!(chosen(&here.home()), Ok(everything()));
            // It is cut short again: what was answered still holds.
            assert_eq!(here.with_power(3, |tools| finish(&here.home(), Choices::default(), tools).unwrap()).0, Err(Cut));
            assert_eq!(chosen(&here.home()), Ok(Choices::default()));
            let (report, _) = here.with_power(usize::MAX, |tools| finish(&here.home(), Choices::default(), tools));
            assert!(report.unwrap().unwrap().unfinished.is_empty());
            assert!(!here.home().join(KEY).exists());
            if key_there {
                assert_eq!(here.files(), whole.files());
                assert_eq!(pending(&here.home()), Ok(None), "the other profile stays for good");
            } else {
                assert_eq!(pending(&here.home()), Ok(Some(here.profile())), "what is left of it opens nothing");
            }
        }
        assert_eq!(seen.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_read_is_not_taken_for_an_empty_one() {
        use std::os::unix::fs::PermissionsExt;
        let this = Computer::new();
        let onion = this.home().join("inbox/onion");
        let mode = |mode| fs::set_permissions(&onion, fs::Permissions::from_mode(mode)).unwrap();
        mode(0);
        if fs::read_dir(&onion).is_ok() {
            return; // root reads everything
        }
        let (report, _) = this.with_power(usize::MAX, |tools| start(&this.home(), Choices::default(), tools));
        let report = report.unwrap();
        mode(0o700);
        assert!(report.unfinished.iter().any(|line| line.starts_with(&*onion.to_string_lossy())), "{report}");
        assert!(!is_there(&this.home().join(KEY)), "the key goes all the same");
        assert!(is_there(&this.home().join(MARKER)), "the next start tries again");
        let (report, _) = this.with_power(usize::MAX, |tools| finish(&this.home(), Choices::default(), tools));
        assert_eq!(report.unwrap().unwrap().unfinished, Vec::<String>::new());
        assert!(!is_there(&onion.join("hs_ed25519_secret_key")));
        this.check_foreign("at the end");
    }
}
