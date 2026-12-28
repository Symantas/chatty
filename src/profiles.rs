// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Separate profiles: one person, several identities that nobody can connect.
//!
//! The Chatty home itself is the default profile. Each other one is a complete
//! home of its own, in `<home>/profiles/<name>/`: its own key, passphrase,
//! contacts, onion address, certificate, Tor (a process and data folder of its
//! own, so other entries into the Tor network and other circuits) and folder for
//! received files. Nothing in one refers to another. (But they are in the home of
//! the default one, so a chat in that can reach the files of all.)
//!
//! What would connect two of them: the same username, key or address
//! ([`shared_with`]), and both coming and going at the same moments
//! ([`Open`], [`open_beside`]). A profile's name is a folder's name: whoever can
//! read this computer's files sees it, and friends never do.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

/// The folder of all profiles but the default one, in the Chatty home.
const FOLDER: &str = "profiles";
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

/// Where the profile called `name` is, in the Chatty home `home`.
pub fn path(home: &Path, name: &str) -> Result<PathBuf, String> {
    check_name(name)?;
    Ok(home.join(FOLDER).join(name))
}

/// The homes of all profiles in the Chatty home `home`, sorted; the default one, `home` itself, is not
/// among them. Every real folder counts, whatever it is called or holds; links do not, as they lead elsewhere.
pub fn profile_homes(home: &Path) -> io::Result<Vec<PathBuf>> {
    let folder = home.join(FOLDER);
    match fs::symlink_metadata(&folder) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e),
        Ok(found) if !found.is_dir() => {
            return Err(io::Error::new(ErrorKind::NotADirectory, format!("{} is not a folder", folder.display())));
        }
        Ok(_) => {}
    }
    let mut homes = Vec::new();
    for entry in fs::read_dir(&folder)? {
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

/// The Chatty home that `home`, perhaps a profile in it, belongs to.
pub fn base(home: &Path) -> &Path {
    let folder = home.parent().filter(|folder| folder.file_name().is_some_and(|name| name == FOLDER));
    folder.and_then(Path::parent).unwrap_or(home)
}

/// What the profile in `home` is called.
pub fn name_of(home: &Path) -> String {
    let name = home.file_name().filter(|_| is_profile(home));
    name.map_or(DEFAULT.to_owned(), |name| crate::protocol::printable(&name.to_string_lossy(), 80))
}

/// The homes of the other profiles that are set up beside the one in `home`.
pub fn others(home: &Path) -> io::Result<Vec<PathBuf>> {
    let base = base(home);
    let mut homes = vec![base.to_owned()];
    homes.extend(profile_homes(base)?);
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
        let file = match OpenOptions::new().write(true).open(other.join(OPEN)) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => continue, // never was
            Err(e) => return Err(e),
        };
        match file.try_lock() {
            Ok(()) => drop(file.unlock()),
            Err(TryLockError::WouldBlock) => open.push(name_of(&other)),
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
    Ok(open)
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
        assert_eq!(path(Path::new("/home"), "work"), Ok(Path::new("/home").join("profiles").join("work")));
    }

    #[test]
    fn homes_are_the_real_folders_only_and_never_the_default_one() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        assert_eq!(profile_homes(home).unwrap(), Vec::<PathBuf>::new());
        let folder = home.join("profiles");
        for name in ["work", "Club", "a b"] {
            fs::create_dir_all(folder.join(name)).unwrap();
        }
        fs::write(folder.join("notes.txt"), "").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path(), folder.join("elsewhere")).unwrap();
        // (a folder that --profile would refuse is one to wipe all the same)
        assert_eq!(profile_homes(home).unwrap(), ["Club", "a b", "work"].map(|name| folder.join(name)));
        let work = folder.join("work");
        assert!(is_profile(&work) && !is_profile(home));
        assert_eq!((base(&work), base(home)), (home, home));
        assert_eq!((name_of(&work).as_str(), name_of(home).as_str()), ("work", "default"));
        let other = tempfile::tempdir().unwrap();
        write(other.path().join("profiles"), "");
        assert!(profile_homes(other.path()).is_err());
    }

    #[test]
    fn a_copied_key_address_or_certificate_is_found_from_either_side() {
        let files: Vec<_> = OWN.into_iter().chain([("inbox/onion-0123456789abcdef.crt", "certificate")]).collect();
        for (file, what) in &files {
            let dir = tempfile::tempdir().unwrap();
            let (home, work) = (dir.path().to_owned(), dir.path().join("profiles/work"));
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
        let (home, work) = (dir.path().to_owned(), dir.path().join("profiles/work"));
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
