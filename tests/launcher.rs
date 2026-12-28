// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What the launcher does for the process with your keys, and what it refuses (Linux). A chat begins once in a
//! process, so all of it is one test.
#![cfg(target_os = "linux")]

#[path = "common/fake_tor.rs"]
mod fake_tor;

mod common {
    /// (nobody goes through that Tor here)
    pub async fn until(mut done: impl FnMut() -> bool) -> bool {
        done()
    }
}

use std::collections::BTreeSet;
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::{Arc, Mutex};

use chatty::parts::channel::pair;
use chatty::parts::launcher::{does_the_rest, lanes, KeyringEntry, Lanes, Launcher, Pids, Serving};
use chatty::parts::wire::{Begin, Kept, KeyringAsks};
use chatty::tor::Place;
use chatty::tor_auth::{Access, ClientSecret, FindAccess};
use keyring::credential::CredentialApi;

/// The stand-in Tor's address.
const ONION: &str = "aliceaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaid.onion";
const INSIDE: &str = "CHATTY_TEST_INSIDE";

/// In a process of its own, which has the stand-in Tor and no keyring.
#[test]
fn the_launcher_does_only_what_belongs_to_the_chat() {
    if let Some(folder) = std::env::var_os(INSIDE) {
        return inside(folder.as_ref());
    }
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let tor = runtime.block_on(fake_tor::FakeTor::start());
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "the_launcher_does_only_what_belongs_to_the_chat", "--nocapture"])
        .env(INSIDE, dir.path())
        .env("CHATTY_NO_KEYRING", "1")
        .env("CHATTY_ALLOW_DEBUGGING", "1")
        .env("CHATTY_TOR", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/fake-tor.sh"))
        .env("CHATTY_TEST_ONION", ONION)
        .env("CHATTY_TEST_TOR", dir.path())
        .env("CHATTY_TEST_SOCKS", tor.socks())
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn inside(folder: &std::path::Path) {
    let home = folder.join("home");
    std::fs::create_dir_all(home.join("inbox")).unwrap();
    let (serves, asks) = lanes().unwrap();
    let _its_end = in_the_launcher(serves);
    let launcher = Arc::new(Launcher::new(asks).unwrap());

    // Your friends: the stand-in Tor starts only when somebody may find you.
    let access = Arc::new(Mutex::new(access(&[1])));
    let find: FindAccess = {
        let access = access.clone();
        Arc::new(move || access.lock().unwrap().clone())
    };
    let quiet: chatty::logging::Log = Arc::new(|_, _| {});

    // Before the chat has begun, it knows of no folder to run a Tor in, nor one to erase.
    assert!(launcher.start_tor(None, find.clone(), quiet.clone()).is_err());
    assert!(launcher.erase().contains("Nothing was erased"));
    assert!(launcher.open_beside().is_err());

    let begin = |home: std::path::PathBuf| Begin { home, bridges: Ok(String::new()), own_tor: false, looks: false };
    assert!(launcher.is_alive());
    launcher.begin(begin(home.clone())).unwrap();
    assert!(does_the_rest().is_some());
    // Whoever takes over the process with your keys can't have it begin elsewhere.
    let again = launcher.begin(begin(folder.to_owned())).unwrap_err();
    assert!(again.contains("begun already"), "{again}");

    // Nor have it connect to anything that isn't Chatty's own Tor, or take connections anywhere else.
    assert!(launcher.tor_is_at(Some(Place::here(22))).is_err());
    assert!(launcher.listen(Place::Socket(folder.join("inbox.sock"))).is_err());
    assert!(!folder.join("inbox.sock").exists());

    // Tor, with an onion service: whom it lets in changes with your friends, also when it is started again.
    launcher.listen(Place::inbox_in(&home.join("inbox")).unwrap().unwrap_or(Place::here(0))).unwrap();
    let service = launcher.start_tor(Some(7878), find.clone(), quiet.clone()).unwrap();
    let place = service.socks.clone().unwrap();
    launcher.tor_is_at(Some(place)).unwrap();
    assert!(launcher.tor_is_at(Some(Place::here(22))).is_err());
    let allowed = || std::fs::read_to_string(folder.join(format!("{ONION}.clients"))).unwrap().lines().count();
    let at_first = allowed();
    *access.lock().unwrap() = self::access(&[1, 2]);
    let asked = std::time::Instant::now();
    while allowed() != at_first + 1 {
        assert!(asked.elapsed().as_secs() < 30, "the new friend is not let in");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    drop(service);

    // There is no clipboard here, nor a keyring, and each says so instead of waiting.
    assert!(!launcher.copy("chatty3.x"));
    assert!(launcher.paste().is_empty());
    let missing = launcher.keyring(&KeyringAsks::Get { of: Kept::Anchor, name: "x".into() }).unwrap_err();
    assert!(missing.to_string().contains("no secret service"), "{missing}");
    assert!(KeyringEntry::new("another program", "x").is_none(), "only what is Chatty's");
    assert!(KeyringEntry::new("chatty", "x").is_none_or(|entry| entry.get_secret().is_err()));

    std::fs::write(home.join("identity.key"), "keys").unwrap();
    let said = launcher.erase();
    assert!(!home.join("identity.key").exists(), "{said}");
}

/// The launcher is another process than the one that asks it. It ends once this is dropped.
#[allow(unsafe_code)]
fn in_the_launcher(serves: Lanes) -> UnixStream {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    // SAFETY: the child goes on with its copy of this thread, and leaves by `_exit`, so nothing of the test runs twice.
    if unsafe { libc::fork() } != 0 {
        return ours;
    }
    drop(ours);
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (network, _network) = pair().unwrap();
        let (files, _files) = pair().unwrap();
        let serving = Serving::start(serves, network, Some(files), Pids::default()).unwrap();
        let _ = theirs.read_exact(&mut [0]);
        serving.end();
    }));
    // SAFETY: only ends this process.
    unsafe { libc::_exit(done.is_err().into()) }
}

fn access(friends: &[u8]) -> Access {
    let friends: BTreeSet<_> = friends.iter().map(|&n| [n; 32]).collect();
    Access { friends, inboxes: BTreeSet::new(), secret: Some(Arc::new(ClientSecret::new(|secret| *secret = [7; 32]))) }
}
