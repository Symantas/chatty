// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Separate profiles, and appearing offline, with the program run for real.

#[cfg(unix)]
mod common;
#[cfg(unix)]
#[path = "common/fake_tor.rs"]
mod fake_tor;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use chatty::keystore::{KeyStore, NullAnchor};

const PW: &str = "a tall green lamp sings";
const WORK_PW: &str = "four boats under moss";

fn chatty(home: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_chatty"));
    command.arg("--terminal").arg("--home").arg(home).args(args);
    command.env("CHATTY_NO_KEYRING", "1").env_remove("CHATTY_HOME").env_remove("CHATTY_BRIDGES");
    command.env_remove("LD_LIBRARY_PATH"); // cargo sets it for its tests; Chatty asks before it goes on with it
    command.env("HOME", home.parent().unwrap()).env("USERPROFILE", home.parent().unwrap());
    command
}

fn finish(mut command: Command, input: &str) -> Output {
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // It may be done before it reads this (it refused at once).
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

/// Whether it went well, and all it said.
fn run(home: &Path, args: &[&str], input: &str) -> (bool, String) {
    let output = finish(chatty(home, args), input);
    (output.status.success(), String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr))
}

fn opened(home: &Path, passphrase: &str) -> KeyStore {
    let store = KeyStore::with_anchor(home, Box::new(NullAnchor));
    store.unlock(passphrase.as_bytes()).unwrap();
    store
}

/// The default profile (alice), and `work` (mallard).
fn two_profiles(home: &Path) {
    assert!(run(home, &["setup"], &format!("alice\n{PW}\n{PW}\n")).0);
    let (done, said) = run(home, &["profile", "create", "work"], &format!("{PW}\nmallard\n{WORK_PW}\n{WORK_PW}\n"));
    assert!(done && said.contains("chatty --profile work"), "{said}");
}

#[test]
fn two_profiles_have_other_names_and_keys_and_know_nothing_of_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    assert!(run(&home, &["setup"], &format!("alice\n{PW}\n{PW}\n")).0);
    // The name of the first one is refused, also as Chatty would make it plain.
    let answers = format!("{PW}\nalice\nAlice\nmallard\n{WORK_PW}\n{WORK_PW}\n");
    let (done, said) = run(&home, &["profile", "create", "work"], &answers);
    assert!(done, "{said}");
    assert_eq!(said.matches("Another profile of yours is called alice").count(), 2, "{said}");
    let work = home.with_file_name("home-profiles").join("work");
    let (one, two) = (opened(&home, PW), opened(&work, WORK_PW));
    assert_eq!((one.username().unwrap().as_str(), two.username().unwrap().as_str()), ("alice", "mallard"));
    assert_ne!(one.public_key().unwrap().raw(), two.public_key().unwrap().raw());
    // Each has its own passphrase, contacts and files.
    assert!(!run(&home, &["--profile", "work", "contacts"], &format!("{PW}\n")).0);
    let friend = chatty::crypto::Identity::generate();
    two.add_contact("bob", *friend.public()).unwrap();
    assert!(run(&home, &["--profile", "work", "contacts"], &format!("{WORK_PW}\n")).1.contains("bob"));
    assert!(!run(&home, &["contacts"], &format!("{PW}\n")).1.contains("bob"));
    // No name of one is in the other's files (they are encrypted, but not the names of files).
    let (_, listed) = run(&home, &["profile"], "");
    assert!(listed.contains("  default\n") && listed.contains("  work\n") && !listed.contains("alice"), "{listed}");
    #[cfg(unix)]
    for folder in [home.with_file_name("home-profiles"), work] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&folder).unwrap().permissions().mode() & 0o777, 0o700, "{}", folder.display());
    }
}

#[test]
fn a_wrong_or_missing_name_makes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    for args in [
        &["--profile", "work"][..],
        &["--profile", "work", "contacts"],
        &["--profile", "../elsewhere", "setup"],
        &["profile", "create", "../elsewhere"],
        &["profile", "create", "/tmp"],
        &["profile", "create", "Work"],
        &["profile", "create", "default"],
    ] {
        let (done, said) = run(&home, args, "mallard\n");
        assert!(!done && said.contains("error: "), "{args:?}: {said}");
    }
    assert!(!home.exists() && !dir.path().join("elsewhere").exists());
    // One that is there is not made again, nor its key replaced.
    two_profiles(&home);
    let key = std::fs::read(home.with_file_name("home-profiles").join("work/identity.key")).unwrap();
    let (done, said) = run(&home, &["profile", "create", "work"], &format!("{PW}\nother\n{PW}\n{PW}\n"));
    assert!(!done && said.contains("already"), "{said}");
    assert_eq!(std::fs::read(home.with_file_name("home-profiles").join("work/identity.key")).unwrap(), key);
}

#[test]
fn profiles_that_an_earlier_version_made_are_moved_and_open_as_before() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    two_profiles(&home);
    let (before, beside) = (home.join("profiles/work"), home.with_file_name("home-profiles"));
    std::fs::create_dir(home.join("profiles")).unwrap();
    std::fs::rename(beside.join("work"), &before).unwrap();
    std::fs::remove_dir_all(&beside).unwrap();
    let work = || run(&home, &["--profile", "work", "contacts"], &format!("{WORK_PW}\n"));
    // While it is open it stays, and can be used there.
    let open = chatty::wipe::InUse::share(&before).unwrap();
    let (done, said) = work();
    assert!(done && said.contains("it is open") && before.exists(), "{said}");
    drop(open);
    let (done, said) = work();
    assert!(done && said.contains("a folder of their own") && beside.join("work/identity.key").exists(), "{said}");
    assert!(!home.join("profiles").exists());
    let (done, said) = work();
    assert!(done && !said.contains("a folder of their own"), "said once: {said}");
}

#[test]
fn a_copied_profile_does_not_start() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    two_profiles(&home);
    std::fs::create_dir(home.with_file_name("home-profiles").join("copy")).unwrap();
    for file in ["identity.key", "store.json"] {
        std::fs::copy(
            home.with_file_name("home-profiles").join("work").join(file),
            home.with_file_name("home-profiles").join("copy").join(file),
        )
        .unwrap();
    }
    for args in [&["--profile", "copy", "chat"][..], &["--profile", "work", "direct", "on"], &["--profile", "copy", "invite"]] {
        let (done, said) = run(&home, args, &format!("{WORK_PW}\n"));
        assert!(!done && said.contains("the same key as your profile"), "{args:?}: {said}");
    }
}

#[test]
fn a_new_profile_goes_through_the_bridges_of_the_other_one() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let bridge = "192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567";
    assert!(run(&home, &["setup"], &format!("alice\n{PW}\n{PW}\n")).0);
    let list = dir.path().join("list");
    std::fs::write(&list, bridge).unwrap();
    assert!(run(&home, &["bridges", "set", list.to_str().unwrap()], &format!("{PW}\n")).0);
    let (done, said) = run(&home, &["profile", "create", "work"], &format!("{PW}\nmallard\n{WORK_PW}\n{WORK_PW}\n"));
    assert!(done && said.contains("same bridges"), "{said}");
    assert_eq!(opened(&home.with_file_name("home-profiles").join("work"), WORK_PW).bridges().unwrap().as_deref(), Some(bridge));
    // Without the other's passphrase nobody knows: you are told.
    let (done, said) = run(&home, &["profile", "create", "club"], &format!("\n\nmoth\n{WORK_PW}\n{WORK_PW}\n"));
    assert!(done && said.matches("Not checked").count() == 2 && said.contains("bridges.txt"), "{said}");
}

#[cfg(unix)]
mod over_tor {
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Child, ChildStdin};
    use std::sync::mpsc::{channel, Receiver};
    use std::time::{Duration, Instant};

    use super::fake_tor::{onion, FakeTor};
    use super::*;

    struct Running {
        child: Child,
        stdin: Option<ChildStdin>,
        lines: Receiver<String>,
        seen: Vec<String>,
    }

    impl Running {
        fn start(mut command: Command) -> Running {
            let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
            let (sender, lines) = channel();
            for stream in [Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>, Box::new(child.stderr.take().unwrap())] {
                let sender = sender.clone();
                std::thread::spawn(move || {
                    BufReader::new(stream).lines().map_while(Result::ok).for_each(|line| drop(sender.send(line)));
                });
            }
            Running { stdin: child.stdin.take(), child, lines, seen: vec![] }
        }

        fn type_line(&mut self, line: &str) {
            writeln!(self.stdin.as_mut().unwrap(), "{line}").unwrap();
        }

        /// Wait for a new line containing `text`; returns it.
        fn expect(&mut self, text: &str) -> String {
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    Ok(line) => {
                        self.seen.push(line.clone());
                        if line.contains(text) {
                            return line;
                        }
                    }
                    Err(_) => panic!("never saw {text:?}; saw:\n{}", self.seen.join("\n")),
                }
            }
        }

        fn finish(mut self) {
            self.stdin = None;
            assert!(self.child.wait().unwrap().success(), "{}", self.seen.join("\n"));
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// A network with nobody on it, and a runtime for it.
    fn network(dir: &Path) -> (tokio::runtime::Runtime, FakeTor) {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let tor = runtime.block_on(FakeTor::start());
        let folder = dir.join("network");
        std::fs::create_dir(&folder).unwrap();
        *tor.folder.lock().unwrap() = Some(folder);
        (runtime, tor)
    }

    fn on_tor(home: &Path, name: &str, tor: &FakeTor, args: &[&str]) -> Command {
        let mut command = chatty(home, args);
        command
            .env("CHATTY_TOR", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/fake-tor.sh"))
            .env("CHATTY_TEST_ONION", onion(name))
            .env("CHATTY_TEST_TOR", tor.folder.lock().unwrap().as_ref().unwrap())
            .env("CHATTY_TEST_SOCKS", tor.socks());
        command
    }

    fn invite_code(home: &Path, name: &str, tor: &FakeTor, args: &[&str], passphrase: &str) -> String {
        let output = finish(on_tor(home, name, tor, args), &format!("{passphrase}\n"));
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        // (the stand-in Tor leaves its note behind when it ends)
        let _ = std::fs::remove_file(tor.folder.lock().unwrap().as_ref().unwrap().join(onion(name)));
        let code = said.lines().find(|line| line.starts_with("chatty3."));
        code.unwrap_or_else(|| panic!("no code: {said}{}", String::from_utf8_lossy(&output.stderr))).to_owned()
    }

    fn published(tor: &FakeTor, name: &str) -> bool {
        tor.folder.lock().unwrap().as_ref().unwrap().join(onion(name)).exists()
    }

    fn asked(tor: &FakeTor, name: &str) -> usize {
        tor.asked.lock().unwrap().iter().filter(|asked| **asked == onion(name)).count()
    }

    #[test]
    fn two_profiles_never_share_a_name_key_or_address() {
        let dir = tempfile::tempdir().unwrap();
        let (_runtime, tor) = network(dir.path());
        let home = dir.path().join("home");
        two_profiles(&home);
        let one = invite_code(&home, "alice", &tor, &["direct", "on"], PW);
        let two = invite_code(&home, "mallard", &tor, &["--profile", "work", "direct", "on"], WORK_PW);
        let [one, two] = [one, two].map(|code| chatty::invite::Invite::decode(&code).unwrap());
        assert_ne!(one.username, two.username);
        assert_ne!(one.key.raw(), two.key.raw());
        assert_ne!(one.client, two.client, "the key their Tors find friends with");
        let (a, b) = (&one.inbox, &two.inbox);
        assert!(a.host != b.host && a.fingerprint != b.fingerprint);
        // Each has a Tor of its own, with data of its own, and nothing of the other's is in its folder.
        let work = home.with_file_name("home-profiles").join("work");
        for file in ["identity.key", "store.json", "inbox/onion/hostname"] {
            assert_ne!(std::fs::read(home.join(file)).unwrap(), std::fs::read(work.join(file)).unwrap(), "{file}");
        }
        assert!(home.join("inbox/tor").is_dir() && work.join("inbox/tor").is_dir());

        // Should they get the same address all the same, as from a copied folder, neither starts.
        std::fs::copy(home.join("inbox/onion/hostname"), work.join("inbox/onion/hostname")).unwrap();
        for (args, passphrase) in [(&["chat"][..], PW), (&["--profile", "work", "chat"], WORK_PW)] {
            let output = finish(on_tor(&home, "alice", &tor, args), &format!("{passphrase}\n"));
            let said = String::from_utf8_lossy(&output.stderr).into_owned();
            assert!(!output.status.success() && said.contains("the same address on Tor as your profile"), "{said}");
        }
        assert!(!published(&tor, "alice"));
    }

    #[test]
    fn two_profiles_are_not_online_together_unasked() {
        let dir = tempfile::tempdir().unwrap();
        let (_runtime, tor) = network(dir.path());
        let home = dir.path().join("home");
        two_profiles(&home);
        invite_code(&home, "alice", &tor, &["direct", "on"], PW);
        invite_code(&home, "mallard", &tor, &["--profile", "work", "direct", "on"], WORK_PW);
        let mut chat = Running::start(on_tor(&home, "alice", &tor, &["chat"]));
        chat.type_line(PW);
        chat.expect("chatting over Tor as alice");
        let work = || on_tor(&home, "mallard", &tor, &["--profile", "work", "chat"]);
        let output = finish(work(), &format!("{WORK_PW}\n"));
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(!output.status.success() && said.contains("'default' is online too"), "{said}");
        assert!(!published(&tor, "mallard"));
        // Appearing offline it may run beside it, and comes online once the other is gone.
        let mut hidden = work();
        hidden.arg("--offline");
        let mut hidden = Running::start(hidden);
        hidden.type_line(WORK_PW);
        hidden.expect("you appear offline");
        hidden.type_line("/online");
        hidden.expect("'default' is online too");
        assert!(!published(&tor, "mallard"));
        chat.type_line("/offline");
        chat.expect("you appear offline");
        hidden.type_line("/online");
        hidden.expect("you are online: friends can reach you");
        chat.type_line("/online"); // it was, before the other one
        chat.expect("'work' is online too");
        assert!(published(&tor, "mallard") && !published(&tor, "alice"));
        hidden.type_line("/quit");
        hidden.finish();
        chat.type_line("/quit");
        chat.finish();
    }

    #[test]
    fn appearing_offline_publishes_no_inbox_and_dials_nobody_until_you_write() {
        let dir = tempfile::tempdir().unwrap();
        let (_runtime, tor) = network(dir.path());
        let (alice, bob) = (dir.path().join("a/home"), dir.path().join("b/home"));
        let mut codes = vec![];
        for (home, name) in [(&alice, "alice"), (&bob, "bob")] {
            assert!(run(home, &["setup"], &format!("{name}\n{PW}\n{PW}\n")).0);
            codes.push(invite_code(home, name, &tor, &["direct", "on"], PW));
        }
        for (home, code) in [(&alice, &codes[1]), (&bob, &codes[0])] {
            assert!(run(home, &["add", "--yes", code], &format!("{PW}\n")).0);
        }
        let mut b = Running::start(on_tor(&bob, "bob", &tor, &["chat"]));
        b.type_line(PW);
        b.expect("chatting over Tor");
        let mut a = Running::start(on_tor(&alice, "alice", &tor, &["chat", "--offline"]));
        a.type_line(PW);
        a.expect("you appear offline");
        std::thread::sleep(Duration::from_secs(7)); // contacts are looked at every 5 seconds
        assert!(!published(&tor, "alice"));
        assert_eq!(asked(&tor, "bob"), 0, "nobody was written to");
        assert!(asked(&tor, "alice") > 0, "bob looked for her");
        // Two at once: in the order they were typed.
        a.type_line("only for you");
        a.type_line("and this");
        a.expect("connecting to bob first: they will see you");
        b.expect("alice: only for you");
        b.expect("alice: and this");
        b.type_line("hi");
        a.expect("bob: hi");
        assert_eq!(asked(&tor, "bob"), 1);
        assert!(!published(&tor, "alice"));
        // Online for all, and offline again.
        a.type_line("/online");
        a.expect("you are online: friends can reach you");
        assert!(published(&tor, "alice"));
        // Only for bob, and nobody (the stand-in Tor ends if there is no key: that would be for everybody).
        let folder = tor.folder.lock().unwrap().clone().unwrap();
        let clients = std::fs::read_to_string(folder.join(onion("alice") + ".clients")).unwrap();
        let bobs = chatty::tor_auth::base32(&chatty::invite::Invite::decode(&codes[1]).unwrap().client);
        assert!(clients.lines().count() == 2 && clients.contains(&bobs), "{clients}");
        a.type_line("/offline");
        a.expect("you appear offline");
        assert!(!published(&tor, "alice"));
        b.expect("alice went offline");
        a.type_line("/quit");
        a.finish();
        b.type_line("/quit");
        b.finish();
    }
}
