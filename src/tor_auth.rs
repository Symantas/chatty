// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Who can find your inbox: Tor's client authorization for onion services.
//!
//! What Tor's network holds about your onion service (its descriptor) is sealed for the
//! keys of your friends. Someone else who has your address, from your invite code say,
//! cannot open it, so they do not learn how to reach your inbox. They can still see that a
//! descriptor is there: see docs/how-it-works.md for what that tells them.
//!
//! Everyone has one such key pair, for this and nothing else. The public half is in your
//! invite code; the secret half opens the descriptors of the friends who added you.
//!
//! Tor reads the keys from files as it starts, and only then. Such files would show who
//! your friends are, and hold your secret. So on Linux they are files in memory, which only that
//! Tor gets: in its folders there are links for that moment ([`Files`]), which mean something
//! only inside it. Elsewhere the files themselves are there for that moment. What stays is one
//! key that belongs to nobody. Tor takes a service without
//! any authorized key for a public one, so that one is always there, and a Tor that says it
//! did not take a key is not kept.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::crypto::random_bytes;
use crate::keystore::make_private_dir;
use crate::locked::Locked;

/// The public half: which descriptors are sealed for it is up to those who have it.
pub type ClientKey = [u8; 32];

/// The secret half of your key.
#[derive(Debug)]
pub struct ClientSecret(Locked<32>);

impl ClientSecret {
    /// The secret that `fill` writes: 32 random bytes, or as good as.
    pub fn new(fill: impl FnOnce(&mut [u8; 32])) -> ClientSecret {
        ClientSecret(Locked::new(fill))
    }

    /// For the part of Chatty that starts Tor.
    pub(crate) fn with<T>(&self, see: impl FnOnce(&[u8; 32]) -> T) -> T {
        self.0.with(|secret| see(secret))
    }

    pub fn public(&self) -> ClientKey {
        self.0.with(|secret| x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES))
    }
}

/// Check a friend's key. With one of the few weak ones the shared secret is always zero, so
/// what is sealed for it is open to everybody. (Tor even ends if it gets the key of all zeros.)
pub fn check_client_key(key: &ClientKey) -> Result<(), String> {
    // Every secret is a multiple of 8, and that is what makes these zero: so any secret shows it.
    if x25519_dalek::x25519([1; 32], *key) == [0; 32] {
        return Err("the key for finding an address is a weak one".into());
    }
    Ok(())
}

/// Who may find your onion service, and whose you can find. The default: nobody.
#[derive(Clone, Debug, Default)]
pub struct Access {
    /// The keys of your friends.
    pub friends: BTreeSet<ClientKey>,
    /// Their onion addresses.
    pub inboxes: BTreeSet<String>,
    /// Yours, which opens those.
    pub secret: Option<Arc<ClientSecret>>,
}

impl PartialEq for Access {
    fn eq(&self, other: &Access) -> bool {
        let own = |access: &Access| access.secret.as_ref().map(|secret| secret.public());
        self.friends == other.friends && self.inboxes == other.inboxes && own(self) == own(other)
    }
}

/// Says who has access now: asked again and again while Tor runs.
pub type FindAccess = Arc<dyn Fn() -> Access + Send + Sync>;

/// For a service that nobody is to find.
pub fn nobody() -> FindAccess {
    Arc::new(Access::default)
}

/// The key of nobody: it stays, so that the service is never a public one.
const NOBODY: &str = "nobody.auth";
/// In the folder of the service's keys: who may find it. Tor gives this name.
pub const AUTHORIZED: &str = "authorized_clients";
/// In Tor's data folder: whose services you can find.
pub const FRIENDS: &str = "friends";

/// The files Tor reads the keys from. Dropped, only [`NOBODY`]'s is left.
#[derive(Debug)]
pub struct Files {
    /// Who may find your service, if there is one.
    authorized: Option<PathBuf>,
    /// Your friends' addresses, each with your secret, if you have one.
    pub own: Option<PathBuf>,
    /// What the links in these folders lead to, for the Tor that gets it.
    #[cfg(target_os = "linux")]
    notes: Vec<crate::sealed::Sealed>,
}

impl Files {
    /// Write them for a Tor that is about to start: the service's keys are in `onion_dir` (None: it
    /// has no service), and Tor's own files in `data_dir`. Whatever keys were there before are gone, or it fails.
    pub fn write(onion_dir: Option<&Path>, data_dir: &Path, access: &Access) -> io::Result<Files> {
        let (authorized, own) = (onion_dir.map(|dir| dir.join(AUTHORIZED)), data_dir.join(FRIENDS));
        for dir in authorized.iter().chain([&own]) {
            make_private_dir(dir)?;
            empty(dir)?;
        }
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut files = Files {
            authorized,
            own: access.secret.is_some().then_some(own),
            #[cfg(target_os = "linux")]
            notes: Vec::new(),
        }; // (from here on, removed if this fails)
        let public = |key: &ClientKey| Zeroizing::new(format!("descriptor:x25519:{}", base32(key)));
        if let Some(authorized) = files.authorized.clone() {
            // Nobody knows its secret: that is forgotten here.
            write_new(&authorized.join(NOBODY), &public(&ClientSecret::new(|secret| *secret = random_bytes()).public()))?;
            for (number, key) in access.friends.iter().enumerate() {
                files.note(&authorized.join(format!("{number}.auth")), &public(key))?;
            }
        }
        if let (Some(secret), Some(own)) = (&access.secret, files.own.clone()) {
            let secret = secret.0.with(|secret| Zeroizing::new(base32(secret)));
            for (number, onion) in access.inboxes.iter().enumerate() {
                let name = onion.trim_end_matches(".onion");
                let line = Zeroizing::new(format!("{name}:descriptor:x25519:{}", *secret));
                files.note(&own.join(format!("{number}.auth_private")), &line)?;
            }
        }
        Ok(files)
    }

    /// Have Tor find `text` at `path`, and nobody else.
    #[cfg(target_os = "linux")]
    fn note(&mut self, path: &Path, text: &str) -> io::Result<()> {
        use crate::sealed::{Cannot, Sealed};
        let note = Sealed::note("key", text.as_bytes()).map_err(|e| {
            let (Cannot::Ever(why) | Cannot::Now(why)) = e;
            io::Error::other(why)
        })?;
        std::os::unix::fs::symlink(note.path(), path)?;
        self.notes.push(note);
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn note(&mut self, path: &Path, text: &str) -> io::Result<()> {
        write_new(path, text)
    }

    /// Give them to the Tor that `command` starts. To be kept until it has read them.
    pub fn hand_to(&self, command: &mut std::process::Command) {
        #[cfg(target_os = "linux")]
        crate::sealed::hand_on(command, &self.notes);
        let _ = command;
    }
}

/// Whether `path` is a link that [`Files`] made for a Tor. (One that was killed may leave it: it leads nowhere.)
#[cfg(target_os = "linux")]
pub fn is_link_for_tor(path: &Path) -> bool {
    fs::read_link(path).is_ok_and(|to| to.starts_with("/proc/self/fd"))
}

impl Drop for Files {
    fn drop(&mut self) {
        for dir in self.authorized.iter().chain(&self.own) {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten().filter(|entry| entry.file_name() != NOBODY) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// Whether [`Files`] gives this name in [`AUTHORIZED`].
pub fn is_authorized_file(name: &str) -> bool {
    name == NOBODY || is_numbered(name, ".auth")
}

/// Whether [`Files`] gives this name in [`FRIENDS`]. Such a file holds your secret.
pub fn is_friend_file(name: &str) -> bool {
    is_numbered(name, ".auth_private")
}

fn is_numbered(name: &str, ending: &str) -> bool {
    name.strip_suffix(ending).is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

fn empty(dir: &Path) -> io::Result<()> {
    fs::read_dir(dir)?.try_for_each(|entry| fs::remove_file(entry?.path()))
}

fn write_new(path: &Path, text: &str) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(text.as_bytes())
}

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// RFC 4648 base32 as Tor writes it: small letters, no padding.
pub fn base32(data: &[u8]) -> String {
    // whole from the start: it may be a secret, and growing would leave parts of it behind
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let (mut bits, mut count) = (0u16, 0);
    for &byte in data {
        (bits, count) = (bits << 8 | u16::from(byte), count + 8);
        while count >= 5 {
            count -= 5;
            out.push(char::from(ALPHABET[usize::from(bits >> count & 31)]));
        }
        bits &= (1 << count) - 1;
    }
    if count > 0 {
        out.push(char::from(ALPHABET[usize::from(bits << (5 - count) & 31)]));
    }
    out
}

/// The bytes `text` stands for, if it is exactly how [`base32`] writes them.
pub fn from_base32(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut bits, mut count) = (Vec::new(), 0u16, 0);
    for c in text.bytes() {
        let value = ALPHABET.iter().position(|&a| a == c)? as u16;
        (bits, count) = (bits << 5 | value, count + 5);
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    (base32(&out) == text).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(byte: u8) -> Arc<ClientSecret> {
        Arc::new(ClientSecret::new(|secret| *secret = [byte; 32]))
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    #[test]
    fn base32_as_in_the_rfc() {
        for (data, text) in [("", ""), ("f", "my"), ("fo", "mzxq"), ("foo", "mzxw6"), ("foob", "mzxw6yq"), ("fooba", "mzxw6ytb")] {
            assert_eq!(base32(data.as_bytes()), text);
            assert_eq!(from_base32(text), Some(data.as_bytes().to_vec()));
        }
        assert_eq!((from_base32("mz"), from_base32("MY"), from_base32("m1"), from_base32("a")), (None, None, None, None));
        let key: [u8; 32] = random_bytes();
        assert_eq!((base32(&key).len(), from_base32(&base32(&key))), (52, Some(key.to_vec())));
    }

    #[test]
    fn weak_keys_are_refused() {
        let mut one = [0; 32];
        one[0] = 1;
        let mut minus_one = [0xff; 32];
        (minus_one[0], minus_one[31]) = (0xec, 0x7f);
        let eight = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800";
        let eight: ClientKey = hex::decode(eight).unwrap().try_into().unwrap();
        for weak in [[0; 32], one, minus_one, eight] {
            assert!(check_client_key(&weak).is_err(), "{weak:?}");
        }
        assert_eq!(check_client_key(&secret(7).public()), Ok(()));
    }

    #[test]
    fn a_service_is_never_without_a_key_and_the_files_go_away() {
        let dir = tempfile::tempdir().unwrap();
        let (onion, data) = (dir.path().join("onion"), dir.path().join("tor"));
        let authorized = onion.join("authorized_clients");
        drop(Files::write(Some(&onion), &data, &Access::default()).unwrap());
        assert_eq!(names(&authorized), [NOBODY]);
        let before = fs::read(authorized.join(NOBODY)).unwrap();
        assert!(before.starts_with(b"descriptor:x25519:") && before.len() == 18 + 52);

        // one that should have been removed is, before the next Tor
        fs::write(authorized.join("removed.auth"), "descriptor:x25519:aaaa").unwrap();
        let onions = ["a".repeat(56) + ".onion", "b".repeat(56) + ".onion"];
        let friends = [secret(1).public(), secret(2).public(), secret(3).public()].into();
        let access = Access { friends, inboxes: onions.clone().into(), secret: Some(secret(9)) };
        let files = Files::write(Some(&onion), &data, &access).unwrap();
        assert_eq!(names(&authorized), ["0.auth", "1.auth", "2.auth", NOBODY]);
        let own = files.own.clone().unwrap();
        assert_eq!(names(&own), ["0.auth_private", "1.auth_private"]);
        // (an erase knows them all, and only them)
        assert!(names(&authorized).iter().all(|name| is_authorized_file(name)) && names(&own).iter().all(|name| is_friend_file(name)));
        assert!(!["bob.auth", ".auth", "0.auth_private"].iter().any(|name| is_authorized_file(name)) && !is_friend_file("0.auth"));
        let (first, wanted) = (own.join("0.auth_private"), format!("{}:descriptor:x25519:{}", "a".repeat(56), base32(&[9; 32])));
        assert_eq!(fs::read_to_string(&first).unwrap(), wanted);
        #[cfg(target_os = "linux")]
        {
            // Another program finds only a link, and nothing where it leads. Tor gets what is there.
            assert!(is_link_for_tor(&first) && is_link_for_tor(&authorized.join("0.auth")));
            let cat = |given: bool| {
                let mut cat = std::process::Command::new("cat");
                if given {
                    files.hand_to(&mut cat);
                }
                String::from_utf8(cat.arg(&first).output().unwrap().stdout).unwrap()
            };
            assert_eq!((cat(false).as_str(), cat(true)), ("", wanted));
        }
        drop(files);
        assert_eq!((names(&authorized), names(&own)), (vec![NOBODY.to_owned()], vec![]));
        assert_ne!(fs::read(authorized.join(NOBODY)).unwrap(), before, "a new one each time");

        // without a service, only what finds others
        fs::remove_dir_all(&onion).unwrap();
        let files = Files::write(None, &data, &access).unwrap();
        assert!(!onion.exists() && names(&own).len() == 2);
        drop(files);
        assert!(names(&own).is_empty());

        // what cannot be removed stops it: it could be a friend you removed
        fs::create_dir_all(authorized.join("odd.auth")).unwrap();
        assert!(Files::write(Some(&onion), &data, &access).is_err());
    }

    #[test]
    fn access_changes_with_each_part_of_it() {
        let access = |friend, onion: &str, own| Access {
            friends: [[friend; 32]].into(),
            inboxes: [onion.to_owned()].into(),
            secret: Some(secret(own)),
        };
        assert_eq!(access(1, "a", 3), access(1, "a", 3));
        for other in [access(2, "a", 3), access(1, "b", 3), access(1, "a", 4), Access::default()] {
            assert_ne!(access(1, "a", 3), other);
        }
    }
}
