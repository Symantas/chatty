// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Separate profiles: one person, several identities that nobody can connect.
//!
//! The Chatty home itself is the default profile. Each other one is a complete
//! home of its own, beside it, in `<home>-profiles/<name>/`: its own key,
//! passphrase, contacts, onion address, certificate, Tor (a process and data
//! folder of its own, so other entries into the Tor network and other circuits)
//! and folder for received files. Nothing in one refers to another, and none is
//! in another's folder, so what may only reach one home reaches no other.
//!
//! Before, they were in the default one's home, in `<home>/profiles/<name>/`.
//! [`move_beside`] brings them out of there at a start. A home is moved by one
//! rename, so it is always whole, in the one place or the other. One that can't
//! be moved yet works where it is, and is found there too. Nothing has to change
//! in the keyring for a move: `keystore` also looks under the name from before.
//!
//! A home of your own can be in a folder that is called like that, too. So [`MARK`] says that a folder is one of profiles. It is
//! there before the first of them, and stays when the default one is erased.
//!
//! What would connect two of them: the same username, key or address
//! ([`shared_with`]), and both coming and going at the same moments
//! ([`Open`], [`open_beside`]). A profile's name is a folder's name: whoever can
//! read this computer's files sees it, and friends never do.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use crate::keystore::{is_there, make_private_dir};

/// The folder of all profiles but the default one is called as the Chatty home, with this added.
const BESIDE: &str = "-profiles";
/// The folder in the Chatty home where they were before.
pub(crate) const BEFORE: &str = "profiles";
/// In that one: locked while homes are moved out of it.
pub(crate) const MOVING: &str = "move.lock";
/// In the folder of all profiles: it is one.
pub(crate) const MARK: &str = "chatty.profiles";
/// What the home itself is called.
pub const DEFAULT: &str = "default";
const MAX_NAME: usize = 32;
/// In a home: locked while its inbox is, or may be, published.
const OPEN: &str = "online.lock";
/// What may never be the same in two homes, and what to call it. (And the certificates, whose files' names vary.)
const OWN: [(&str, &str); 3] =
    [("identity.key", "key"), ("inbox/onion/hs_ed25519_secret_key", "address on Tor"), ("inbox/onion/hostname", "address on Tor")];
/// Larger than any of those.
const MOST_READ: u64 = 64 * 1024;

/// Whether `name` can be a profile's: a folder's name on every system, and never a path.
pub fn check_name(name: &str) -> Result<(), String> {
    let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-';
    if name.is_empty() || name.len() > MAX_NAME || !name.chars().all(plain) || name.starts_with('-') {
        return Err(format!("'{name}' does not work as a profile's name: use 1 to {MAX_NAME} of a-z, 0-9, _ and -"));
    }
    if name == DEFAULT {
        return Err(format!("'{DEFAULT}' is the profile you have without --profile"));
    }
    // Windows opens a device under these names, not a folder.
    let numbered = |device: &str| name.strip_prefix(device).is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit());
    if ["con", "prn", "aux", "nul"].contains(&name) || numbered("com") || numbered("lpt") {
        return Err(format!("'{name}' is a name that Windows keeps for itself: take another"));
    }
    Ok(())
}

/// The folder of the profiles that belong to the Chatty home `home`. None: `home` has no name to call it after.
/// (A link is not followed: the folder is beside the link.)
pub(crate) fn folder(home: &Path) -> Option<PathBuf> {
    let home = match home.file_name() {
        Some(_) => home.to_owned(),
        None => std::path::absolute(home).ok().filter(|home| home.file_name().is_some()).or_else(|| fs::canonicalize(home).ok())?, // "."
    };
    let name = home.file_name()?.to_str()?;
    Some(home.with_file_name(format!("{name}{BESIDE}")))
}

/// Where the profile called `name` is, or would be made, for the Chatty home `home`.
pub fn path(home: &Path, name: &str) -> Result<PathBuf, String> {
    check_name(name)?;
    let before = home.join(BEFORE).join(name);
    Ok(match folder(home).map(|folder| folder.join(name)) {
        Some(beside) if is_there(&beside) || !is_folder(&before) => beside,
        _ => before,
    })
}

/// Make the folder for a new profile called `name`, for the Chatty home `home`.
pub fn make(home: &Path, name: &str) -> Result<PathBuf, String> {
    let said = |path: &Path, e: io::Error| format!("{}: {e}", path.display());
    let mut path = path(home, name)?;
    if was_before(&path) {
        // An empty one, as a setup that was stopped leaves it. Whatever is in there stays.
        fs::remove_dir(&path).map_err(|e| format!("{} is there already, and could not be moved: {e}", path.display()))?;
        path = self::path(home, name)?;
    }
    let folder = path.parent().expect("in the folder of all profiles");
    folder_of_profiles(folder).map_err(|e| said(folder, e))?;
    make_private_dir(&path).map_err(|e| said(&path, e))?;
    Ok(path)
}

/// The folder of all profiles, closed to others. It is never a link: what is in one is not found.
fn private_folder(folder: &Path) -> io::Result<()> {
    if is_there(folder) && !is_folder(folder) {
        return Err(io::Error::new(ErrorKind::NotADirectory, "this is not a folder"));
    }
    make_private_dir(folder)
}

/// The same, with [`MARK`] in it.
fn folder_of_profiles(folder: &Path) -> io::Result<()> {
    private_folder(folder)?;
    if is_marked(folder) {
        return Ok(());
    }
    if let Some(other) = folders_in(folder)?.into_iter().find(|home| has_profiles(home) || is_marked(home)) {
        // (with the mark that one would count as a profile, and nobody would find its own any more)
        let why = format!("{} belongs to another Chatty folder. Move that one elsewhere first", other.display());
        return Err(io::Error::new(ErrorKind::AlreadyExists, why));
    }
    let mark = folder.join(MARK);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    match options.open(&mark) {
        Err(_) if is_marked(folder) => {} // (another start was faster)
        made => drop(made?),
    }
    let _ = crate::keystore::sync_parent(&mark);
    Ok(())
}

/// Whether `folder` says that it is one of profiles.
fn is_marked(folder: &Path) -> bool {
    fs::symlink_metadata(folder.join(MARK)).is_ok_and(|info| info.is_file())
}

/// Whether `folder` is called as one of profiles.
pub(crate) fn is_folder_of_them(folder: &Path) -> bool {
    folder.file_name().is_some_and(|name| name.as_encoded_bytes().ends_with(BESIDE.as_bytes()))
}

/// Whether `home` has, or had, other profiles, which only the default one has. (What asks may be the part with your keys, which can
/// tell that there is a file or folder, but not look into it.)
fn has_profiles(home: &Path) -> bool {
    is_folder(&home.join(BEFORE)) || folder(home).is_some_and(|folder| is_marked(&folder))
}

/// Whether `home` is a Chatty home for sure, also one that is being erased.
fn is_home(home: &Path) -> bool {
    ["identity.key", crate::keystore::OLD_IDENTITY, crate::wipe::MARKER].iter().any(|file| is_there(&home.join(file)))
}

/// A folder, and not a link to one.
fn is_folder(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|info| info.is_dir())
}

/// The homes of all profiles that belong to the Chatty home `home`, sorted, and then those not moved out of it yet;
/// the default one, `home` itself, is not among them. Every real folder counts, whatever it is called or holds;
/// links do not, as they lead elsewhere. A profile has none of its own.
pub fn profile_homes(home: &Path) -> io::Result<Vec<PathBuf>> {
    if is_profile(home) {
        return Ok(vec![]);
    }
    let mut homes = vec![];
    if let Some(folder) = folder(home) {
        homes = folders_in(&folder)?;
        if !is_marked(&folder) {
            homes.retain(|home| !has_profiles(home) && !is_marked(home)); // (another Chatty home, that is no profile)
        }
    }
    homes.extend(folders_in(&home.join(BEFORE))?);
    Ok(homes)
}

fn folders_in(folder: &Path) -> io::Result<Vec<PathBuf>> {
    match fs::symlink_metadata(folder) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e),
        Ok(found) if !found.is_dir() => {
            return Err(io::Error::new(ErrorKind::NotADirectory, format!("{} is not a folder", folder.display())));
        }
        Ok(_) => {}
    }
    let mut homes = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            homes.push(entry.path());
        }
    }
    homes.sort();
    Ok(homes)
}

/// Whether `home` is a profile's, and not a Chatty home itself.
pub fn is_profile(home: &Path) -> bool {
    base(home) != home
}

/// Whether `home` is where a profile's was before: in the home of the default one.
fn was_before(home: &Path) -> bool {
    home.parent().and_then(Path::file_name).is_some_and(|name| name == BEFORE)
}

/// The Chatty home that `home`, perhaps a profile of it, belongs to. The default one may be erased while others stay: then the
/// mark in their folder says so, or in the place from before, the path alone.
pub fn base(home: &Path) -> PathBuf {
    let Some(folder) = home.parent() else { return home.to_owned() };
    if was_before(home) {
        return folder.parent().filter(|_| !has_profiles(home)).unwrap_or(home).to_owned();
    }
    let named_after = folder.file_name().and_then(|name| name.to_str()?.strip_suffix(BESIDE)).filter(|name| !name.is_empty());
    // (no profile's name starts with a dot: that is the home of a user whose folder is called so)
    let hidden = home.file_name().is_none_or(|name| name.as_encoded_bytes().starts_with(b"."));
    let base = named_after.filter(|_| !hidden).map(|name| folder.with_file_name(name));
    base.filter(|base| is_marked(folder) || (is_home(base) && !has_profiles(home))).unwrap_or_else(|| home.to_owned())
}

/// Where the profile in `home` was before [`move_beside`], if it was. None: it is there still, or no profile's.
pub(crate) fn place_before(home: &Path) -> Option<PathBuf> {
    (is_profile(home) && !was_before(home)).then(|| base(home).join(BEFORE).join(home.file_name().unwrap_or_default()))
}

// --- out of the default one's home ---------------------------------------------------------

/// Move the profiles that are still in the Chatty home `home` to their place beside it. What to say of it.
///
/// Each goes by one rename, so there is nothing half done to find: a start that was cut short is simply
/// followed by another. Nothing is replaced, no link is followed, and only what has files of Chatty's goes.
/// A program that puts a folder there gets another profile listed, as it did before, and nothing else: what
/// the keyring knows of a home that was moved can only have a store.json refused, never let in.
pub fn move_beside(home: &Path) -> Vec<String> {
    let before = home.join(BEFORE);
    let Some(beside) = folder(home) else { return vec![] };
    let to_move =
        || -> Vec<PathBuf> { folders_in(&before).unwrap_or_default().into_iter().filter(|home| crate::wipe::anything_in(home)).collect() };
    if is_profile(home) || !is_folder(&before) || (to_move().is_empty() && !is_there(&before.join(MOVING))) {
        return vec![];
    }
    // An erase that was cut short comes first. It finds them in either place.
    if !matches!(crate::wipe::pending(home), Ok(None)) {
        return vec![];
    }
    let lock = match lock_moving(&before) {
        Ok(lock) => lock,
        Err(e) if e.kind() == ErrorKind::NotFound => return vec![], // another start was done just now
        Err(e) => return vec![format!("Your other profiles stay in {} for now: {e}", before.display())],
    };
    let (mut said, mut moved) = (vec![], false);
    for home in to_move() {
        match move_one(&home, &beside) {
            Ok(()) => moved = true,
            Err(why) => said.push(format!("Your profile '{}' stays in {} for now: {why}", name_of(&home), home.display())),
        }
    }
    if moved {
        said.insert(0, format!("Your other profiles have a folder of their own now: {}", beside.display()));
    }
    drop(lock); // (Windows removes no file that is open)
    if to_move().is_empty() {
        let _ = fs::remove_file(before.join(MOVING));
        let _ = fs::remove_dir(&before); // (only an empty one)
    }
    said
}

/// Of two that start at once, one moves them, and the other waits for it.
fn lock_moving(folder: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    crate::keystore::no_follow(&mut options);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(folder.join(MOVING))?;
    for _ in 0..100 {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
    Err(io::Error::new(ErrorKind::WouldBlock, format!("{} stays locked by another program", folder.join(MOVING).display())))
}

fn move_one(home: &Path, folder: &Path) -> Result<(), String> {
    let target = folder.join(home.file_name().ok_or("it has no name")?);
    if is_there(&target) {
        return Err(format!("{} is there already. Rename one of the two", target.display()));
    }
    let open = crate::wipe::InUse::alone(home).map_err(|e| e.to_string())?;
    if open.is_none() || is_online(home).map_err(|e| e.to_string())? {
        return Err("it is open. A later start moves it".into());
    }
    #[cfg(windows)]
    drop(open); // Windows moves no folder with an open file in it: nor, then, one that a Chatty opens just now
    folder_of_profiles(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    fs::rename(home, &target).map_err(|e| e.to_string())?;
    // (if the power goes before that is written down, it is where it was)
    let _ = crate::keystore::sync_parent(&target);
    let _ = crate::keystore::sync_parent(home);
    Ok(())
}

/// What the profile in `home` is called.
pub fn name_of(home: &Path) -> String {
    let name = home.file_name().filter(|_| is_profile(home));
    name.map_or(DEFAULT.to_owned(), |name| crate::protocol::printable(&name.to_string_lossy(), 80))
}

/// The homes of the other profiles that are set up beside the one in `home`.
pub fn others(home: &Path) -> io::Result<Vec<PathBuf>> {
    let base = base(home);
    let mut homes = profile_homes(&base)?;
    homes.insert(0, base);
    homes.retain(|other| other != home && other.join("identity.key").exists());
    Ok(homes)
}

/// Another profile that has the same key, address or certificate as the one in `home`, as a copied
/// folder does: its name, and what it shares. Friends of both would see that they are one person.
pub fn shared_with(home: &Path) -> io::Result<Option<(String, &'static str)>> {
    let ours = own_things(home)?;
    for other in others(home)? {
        let theirs = own_things(&other)?;
        if let Some((what, _)) = ours.iter().find(|thing| theirs.contains(thing)) {
            return Ok(Some((name_of(&other), what)));
        }
    }
    Ok(None)
}

/// What the home in `home` has that no other may have: what it is, and its bytes.
fn own_things(home: &Path) -> io::Result<Vec<(&'static str, zeroize::Zeroizing<Vec<u8>>)>> {
    let mut things = Vec::new();
    for (file, what) in OWN {
        things.extend(small_file(&home.join(file))?.map(|bytes| (what, bytes)));
    }
    let inbox = match fs::read_dir(home.join("inbox")) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(things),
        inbox => inbox?,
    };
    for entry in inbox {
        let path = entry?.path();
        if path.extension().is_some_and(|ending| ending == "crt") {
            things.extend(small_file(&path)?.map(|bytes| ("certificate", bytes)));
        }
    }
    Ok(things)
}

fn small_file(path: &Path) -> io::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    use io::Read;
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(4096));
    file.take(MOST_READ).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// The profile in a home is online, for as long as this lives. Never locks anybody out: it only tells the others.
pub struct Open(File);

impl Open {
    pub fn tell(home: &Path) -> io::Result<Open> {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(home.join(OPEN))?;
        // Another profile that looks here just now holds it for a moment.
        for _ in 0..100 {
            match file.try_lock_shared() {
                Ok(()) => return Ok(Open(file)),
                Err(TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(10)),
                Err(TryLockError::Error(e)) => return Err(e),
            }
        }
        Err(io::Error::new(ErrorKind::WouldBlock, format!("{} stays locked by another program", home.join(OPEN).display())))
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        let _ = self.0.unlock(); // Windows does it only "eventually" for a closed file
    }
}

/// The other profiles that are online now, by name.
///
/// Two that come and go together show whoever has both invite codes that one person has them.
pub fn open_beside(home: &Path) -> io::Result<Vec<String>> {
    #[cfg(target_os = "linux")]
    if let Some(launcher) = crate::parts::launcher::does_the_rest() {
        return launcher.open_beside(); // (their folders are closed to the part with your keys)
    }
    let mut open = Vec::new();
    for other in others(home)? {
        if is_online(&other)? {
            open.push(name_of(&other));
        }
    }
    Ok(open)
}

fn is_online(home: &Path) -> io::Result<bool> {
    let file = match OpenOptions::new().write(true).open(home.join(OPEN)) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false), // never was
        Err(e) => return Err(e),
    };
    match file.try_lock() {
        Ok(()) => file.unlock().map(|()| false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: PathBuf, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn a_name_is_never_a_path() {
        for good in ["work", "a", "club-2", "_x", "com", "com12", "console", &"a".repeat(32)] {
            assert_eq!(check_name(good), Ok(()), "{good}");
        }
        for bad in
            ["", ".", "..", "a/b", "a\\b", "/etc", "Work", "ž", "a b", "-x", "con", "nul", "com1", "lpt9", "default", &"a".repeat(33)]
        {
            assert!(check_name(bad).is_err() && path(Path::new("/home"), bad).is_err(), "{bad}");
        }
        assert_eq!(path(Path::new("/x/.chatty"), "work"), Ok(Path::new("/x/.chatty-profiles").join("work")));
    }

    #[test]
    fn homes_are_the_real_folders_only_and_never_the_default_one() {
        let dir = tempfile::tempdir().unwrap();
        let home = &dir.path().join("home");
        assert_eq!(profile_homes(home).unwrap(), Vec::<PathBuf>::new());
        let (folder, before) = (dir.path().join("home-profiles"), home.join("profiles"));
        for name in ["work", "Club", "a b"] {
            fs::create_dir_all(folder.join(name)).unwrap();
        }
        fs::create_dir_all(before.join("late")).unwrap();
        fs::write(folder.join("notes.txt"), "").unwrap();
        fs::write(folder.join(MARK), "").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path(), folder.join("elsewhere")).unwrap();
        // (a folder that --profile would refuse is one to wipe all the same)
        let late = before.join("late");
        let all = ["Club", "a b", "work"].map(|name| folder.join(name)).into_iter().chain([late.clone()]);
        assert_eq!(profile_homes(home).unwrap(), all.collect::<Vec<_>>());
        let work = folder.join("work");
        assert!(is_profile(&work) && is_profile(&late) && !is_profile(home));
        assert_eq!((&base(&work), &base(&late), &base(home)), (home, home, home));
        assert_eq!((name_of(&work).as_str(), name_of(&late).as_str(), name_of(home).as_str()), ("work", "late", "default"));
        assert_eq!((path(home, "work"), path(home, "late")), (Ok(work.clone()), Ok(late)));
        // A profile has none, whatever is beside it or in it.
        fs::create_dir_all(folder.join("work-profiles/x")).unwrap();
        fs::create_dir_all(work.join("profiles/x")).unwrap();
        assert!(profile_homes(&work).unwrap().is_empty());
        let user = dir.path().join("joe-profiles/.chatty");
        assert_eq!(base(&user), user);
        for file in ["profiles", "../other-profiles"] {
            let other = tempfile::tempdir().unwrap();
            let home = other.path().join("other");
            fs::create_dir(&home).unwrap();
            write(home.join(file), "");
            assert!(profile_homes(&home).is_err(), "{file}");
        }
    }

    /// It needs no more than a folder of that name around a home, as with `--home /x/my-profiles/chatty`.
    #[test]
    fn a_home_of_its_own_in_a_folder_called_like_one_of_profiles_keeps_its_own() {
        for (around, beside) in [("my-profiles", None), ("my-profiles", Some("identity.key")), ("profiles", None)] {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join(around).join("chatty");
            write(home.join("identity.key"), "1");
            write(home.join("profiles/work/identity.key"), "2");
            if let Some(file) = beside {
                write(dir.path().join("my").join(file), "another's");
            }
            let (before, after) = (home.join("profiles/work"), dir.path().join(around).join("chatty-profiles/work"));
            for (work, moves) in [(&before, true), (&after, false)] {
                assert!(!is_profile(&home) && is_profile(work), "{around}");
                assert_eq!((base(work), name_of(work)), (home.clone(), "work".into()));
                assert_eq!((path(&home, "work"), profile_homes(&home).unwrap()), (Ok(work.clone()), vec![work.clone()]));
                assert_eq!(crate::wipe::homes(&home, true).unwrap(), [home.clone(), work.clone()]);
                assert_eq!(move_beside(&home).len(), usize::from(moves));
            }
            // The other one has none, and an erase of it takes nothing of this one. Nor can it make one there.
            let my = dir.path().join("my");
            if around == "my-profiles" {
                assert!(profile_homes(&my).unwrap().is_empty());
                assert!(make(&my, "new").unwrap_err().contains("another Chatty folder") && !is_profile(&home));
            }
            // Its own are found also once it is erased.
            fs::remove_file(home.join("identity.key")).unwrap();
            assert_eq!((base(&after), profile_homes(&home).unwrap()), (home.clone(), vec![after.clone()]));
        }
    }

    #[test]
    fn a_folder_without_the_mark_is_one_of_profiles_only_beside_a_home() {
        let dir = tempfile::tempdir().unwrap();
        let (home, work) = (dir.path().join("x"), dir.path().join("x-profiles/work"));
        write(work.join("identity.key"), "1");
        assert!(!is_profile(&work));
        fs::create_dir(&home).unwrap();
        assert!(!is_profile(&work), "any folder");
        for file in ["identity.key", crate::keystore::OLD_IDENTITY, crate::wipe::MARKER] {
            write(home.join(file), "");
            assert!(is_profile(&work), "{file}");
            fs::remove_file(home.join(file)).unwrap();
        }
        assert_eq!(profile_homes(&home).unwrap(), std::slice::from_ref(&work), "an erase finds it in any case");
        make(&home, "new").unwrap();
        fs::remove_dir(&home).unwrap();
        assert!(is_profile(&work) && dir.path().join("x-profiles").join(MARK).is_file());
    }

    /// A Chatty home as earlier versions left it: with `club` and `work` in it, whose keys are tied to this computer.
    struct Old {
        dir: tempfile::TempDir,
        keeper: crate::vault::MemoryKeeper,
    }

    impl Old {
        fn new() -> Old {
            let old = Old { dir: tempfile::tempdir().unwrap(), keeper: Default::default() };
            write(old.home().join("identity.key"), "of the default one");
            for name in ["club", "work"] {
                let store = old.store(&old.before(name));
                let (device, _) = store.new_device().unwrap();
                store.create_tied(name, name.as_bytes(), Some(&device)).unwrap();
            }
            old
        }
        fn home(&self) -> PathBuf {
            self.dir.path().join("home")
        }
        fn before(&self, name: &str) -> PathBuf {
            self.home().join("profiles").join(name)
        }
        fn beside(&self, name: &str) -> PathBuf {
            self.dir.path().join("home-profiles").join(name)
        }
        fn store(&self, home: &Path) -> crate::keystore::KeyStore {
            let store = crate::keystore::KeyStore::with_anchor(home, Box::new(crate::keystore::NullAnchor));
            store.with_keeper(Box::new(self.keeper.clone())).with_kdf_cost(14)
        }
        /// Both are in their new place, open with their passphrase, and nothing is left of the old one.
        fn check(&self) {
            for name in ["club", "work"] {
                assert_eq!(path(&self.home(), name), Ok(self.beside(name)));
                let store = self.store(&self.beside(name));
                store.unlock(name.as_bytes()).unwrap();
                assert_eq!(store.username().unwrap(), name);
            }
            assert_eq!(profile_homes(&self.home()).unwrap(), ["club", "work"].map(|name| self.beside(name)));
            assert!(!self.home().join("profiles").exists());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(fs::metadata(self.dir.path().join("home-profiles")).unwrap().permissions().mode() & 0o777, 0o700);
            }
            assert!(move_beside(&self.home()).is_empty(), "there is nothing more to do or say");
        }
    }

    #[test]
    fn profiles_in_the_home_of_the_default_one_move_beside_it_and_open_as_before() {
        let old = Old::new();
        let said = move_beside(&old.home());
        assert!(said.len() == 1 && said[0].contains("home-profiles"), "{said:?}");
        old.check();
    }

    #[test]
    fn a_move_that_was_cut_short_goes_on_at_the_next_start() {
        // After the new folder was made, after one of the two went, and after both did.
        for moved in 0..3 {
            let old = Old::new();
            write(old.home().join("profiles").join(MOVING), "");
            private_folder(&old.dir.path().join("home-profiles")).unwrap();
            for name in &["club", "work"][..moved] {
                fs::rename(old.before(name), old.beside(name)).unwrap();
            }
            // Until then both are found where they are.
            assert_eq!(profile_homes(&old.home()).unwrap().len(), 2);
            for name in ["club", "work"] {
                old.store(&path(&old.home(), name).unwrap()).unlock(name.as_bytes()).unwrap();
            }
            move_beside(&old.home());
            old.check();
        }
    }

    #[test]
    fn of_two_starts_at_once_one_moves_them() {
        let old = Old::new();
        let said = std::thread::scope(|scope| {
            let starts = [(); 4].map(|()| scope.spawn(|| move_beside(&old.home())));
            starts.map(|start| start.join().unwrap()).concat()
        });
        assert_eq!(said.len(), 1, "{said:?}");
        old.check();
    }

    #[test]
    fn a_profile_that_is_open_moves_at_a_later_start() {
        let old = Old::new();
        for online in [false, true] {
            let work = old.before("work");
            let in_use = (!online).then(|| crate::wipe::InUse::share(&work).unwrap().unwrap());
            let open = (in_use, online.then(|| Open::tell(&work).unwrap()));
            let said = move_beside(&old.home()).join("\n");
            assert!(said.contains("'work' stays in") && said.contains("it is open"), "{said}");
            assert!(old.beside("club").exists() && !old.beside("work").exists());
            assert_eq!(path(&old.home(), "work"), Ok(old.before("work")));
            assert_eq!(profile_homes(&old.home()).unwrap(), [old.beside("club"), old.before("work")]);
            assert_eq!(others(&old.beside("club")).unwrap(), [old.home(), old.before("work")]);
            drop(open);
        }
        move_beside(&old.home());
        old.check();
    }

    #[test]
    fn a_move_replaces_nothing_and_follows_no_link() {
        let old = Old::new();
        write(old.beside("work").join("identity.key"), "another's");
        write(old.before("notes").join("diary.txt"), "not Chatty's");
        fs::create_dir_all(old.beside("club")).unwrap();
        for _ in 0..2 {
            let said = move_beside(&old.home());
            assert!(said.len() == 2 && said.iter().all(|line| line.contains("is there already")), "{said:?}");
        }
        assert_eq!(fs::read_to_string(old.beside("work").join("identity.key")).unwrap(), "another's");
        old.store(&old.before("work")).unlock(b"work").unwrap();
        assert!(old.before("notes").join("diary.txt").exists() && !old.beside("notes").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let old = Old::new();
            let elsewhere = old.dir.path().join("elsewhere");
            write(elsewhere.join("identity.key"), "x");
            symlink(&elsewhere, old.before("link")).unwrap();
            move_beside(&old.home());
            assert!(!is_there(&old.beside("link")) && is_there(&old.before("link")) && old.beside("work").exists());
            // Nor into a folder that is one.
            let old = Old::new();
            symlink(&elsewhere, old.dir.path().join("home-profiles")).unwrap();
            assert_eq!(move_beside(&old.home()).len(), 2);
            assert!(old.before("work").exists() && !elsewhere.join("work").exists());
            assert!(make(&old.home(), "new").is_err());
        }
    }

    #[test]
    fn an_erase_that_was_cut_short_comes_before_a_move() {
        let old = Old::new();
        write(
            old.before("club").join(crate::wipe::MARKER),
            r#"{"format": "chatty-wipe-v1", "all": false, "received": [], "program": false}"#,
        );
        assert!(move_beside(&old.home()).is_empty());
        assert_eq!(crate::wipe::pending(&old.home()), Ok(Some(old.before("club"))));
        assert!(old.before("work").exists());
    }

    #[test]
    fn a_new_profile_is_made_beside_the_home_also_where_an_empty_one_was() {
        let old = Old::new();
        fs::create_dir(old.before("new")).unwrap();
        assert_eq!(make(&old.home(), "new"), Ok(old.beside("new")));
        assert!(old.beside("new").is_dir() && !old.before("new").exists());
        write(old.before("full").join("diary.txt"), "");
        assert!(make(&old.home(), "full").is_err() && old.before("full").join("diary.txt").exists());
    }

    #[test]
    fn a_copied_key_address_or_certificate_is_found_from_either_side() {
        let files: Vec<_> = OWN.into_iter().chain([("inbox/onion-0123456789abcdef.crt", "certificate")]).collect();
        for (file, what) in &files {
            let dir = tempfile::tempdir().unwrap();
            let (home, work) = (dir.path().join("x"), dir.path().join("x-profiles/work"));
            for (home, number) in [(&home, "1"), (&work, "2")] {
                files.iter().for_each(|(file, _)| write(home.join(file), &format!("{file} {number}")));
            }
            assert_eq!(shared_with(&work).unwrap(), None);
            fs::copy(home.join(file), work.join(file)).unwrap();
            assert_eq!(shared_with(&work).unwrap(), Some(("default".into(), *what)));
            assert_eq!(shared_with(&home).unwrap(), Some(("work".into(), *what)));
        }
    }

    #[test]
    fn a_profile_that_is_online_is_known_to_the_others_until_it_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let (home, work) = (dir.path().join("x"), dir.path().join("x-profiles/work"));
        write(home.join("identity.key"), "1");
        write(work.join("identity.key"), "2");
        assert!(open_beside(&work).unwrap().is_empty());
        let open = Open::tell(&home).unwrap();
        let twice = Open::tell(&home).unwrap(); // the first run goes on into a chat
        drop(twice);
        assert_eq!(open_beside(&work).unwrap(), ["default"]);
        assert!(open_beside(&home).unwrap().is_empty(), "not beside itself");
        drop(open);
        // One that starts while another looks is seen all the same.
        let looking = File::open(home.join(OPEN)).unwrap();
        looking.lock().unwrap();
        let starting = std::thread::spawn({
            let home = home.clone();
            move || Open::tell(&home).unwrap()
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        looking.unlock().unwrap();
        let open = starting.join().unwrap();
        assert_eq!(open_beside(&work).unwrap(), ["default"]);
        drop(open);
        assert!(open_beside(&work).unwrap().is_empty());
    }
}
