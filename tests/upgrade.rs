// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Upgrading: homes that the released 0.4.2, 0.5.0 and 0.6.0 wrote (see
//! `upgrade/make.sh`), opened by this version. Nobody may lose their key,
//! contacts or groups, and whoever has to do something is told what.

#[cfg(unix)]
mod common;
#[cfg(unix)]
#[path = "common/fake_tor.rs"]
mod fake_tor;

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use chatty::crypto::KeyFile;
#[cfg(unix)]
use chatty::invite::Invite;
use chatty::keystore::{KeyStore, MemoryAnchor, NullAnchor};
use chatty::tls::certificate_fingerprint;

const PASSPHRASE: &str = "a tall green lamp sings";
/// Friends on a relay, which Chatty had up to 0.4.
const RELAY: &str = "0.4.2-relay";
/// Friends who connect directly.
const DIRECT: [&str; 3] = ["0.4.2", "0.5.0", "0.6.0"];

fn every_version() -> impl Iterator<Item = &'static str> {
    std::iter::once(RELAY).chain(DIRECT)
}

fn fixtures(version: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/upgrade").join(version)
}

/// Copies of the homes of alice and bob, to be opened and changed.
struct Homes {
    dir: tempfile::TempDir,
    version: &'static str,
}

impl Homes {
    fn of(version: &'static str) -> Homes {
        let dir = tempfile::tempdir().unwrap();
        for name in ["alice", "bob"] {
            copy_private(&fixtures(version).join(name), &dir.path().join(name));
        }
        Homes { dir, version }
    }

    fn home(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// What the old version said to `invite`, `contacts` and `group`.
    fn said(&self, name: &str) -> String {
        std::fs::read_to_string(fixtures(self.version).join(format!("{name}.said"))).unwrap()
    }

    fn safety_number(&self, name: &str) -> String {
        let said = self.said(name);
        let (_, rest) = said.split_once("safety number, ").unwrap();
        rest.split(',').next().unwrap().to_owned()
    }

    /// Run `chatty` in `name`'s home, with the passphrase typed in.
    fn run(&self, name: &str, args: &[&str]) -> Output {
        run(self.command(name, args), &self.typed(name))
    }

    /// The passphrase. Who did not let the old version look at other programs is asked first whether that was them.
    fn typed(&self, name: &str) -> String {
        let not_looking = self.home(name).join("not-watching").exists();
        format!("{}{PASSPHRASE}", if not_looking { "y\n" } else { "" })
    }

    fn command(&self, name: &str, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_chatty"));
        command.arg("--home").arg(self.home(name)).args(args);
        // Nothing of the person who runs the tests: neither their folder nor their keyring.
        command.env("HOME", self.dir.path()).env("CHATTY_NO_KEYRING", "1").env_remove("CHATTY_HOME");
        command.env_remove("LD_LIBRARY_PATH"); // cargo sets it for its tests; Chatty asks before it goes on with it
        command
    }

    fn store(&self, name: &str) -> KeyStore {
        KeyStore::with_anchor(self.home(name), Box::new(NullAnchor))
    }
}

/// Copy a home as Chatty keeps it: readable by nobody else (git does not keep that).
fn copy_private(from: &Path, to: &Path) {
    std::fs::create_dir(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_private(&entry.path(), &target);
        } else {
            std::fs::write(&target, std::fs::read(entry.path()).unwrap()).unwrap();
            private(&target, 0o600);
        }
    }
    private(to, 0o700);
}

#[cfg(unix)]
fn private(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn private(_: &Path, _: u32) {}

fn run(mut command: Command, typed: &str) -> Output {
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // It may be done before it reads this (it refused at once): then nobody takes it.
    if let Err(e) = child.stdin.take().unwrap().write_all(format!("{typed}\n").as_bytes()) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    child.wait_with_output().unwrap()
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr)
}

/// Every file in a home, but the empty locks that any look at it leaves.
fn files(home: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut folders = vec![home.to_owned()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if !path.ends_with("store.lock") && !path.ends_with("open.lock") {
                found.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    found
}

#[test]
fn an_old_home_opens_with_the_same_key_contacts_and_groups() {
    for version in every_version() {
        let homes = Homes::of(version);
        for (name, groups) in [("alice", "friends: bob, carol"), ("bob", "duo: alice")] {
            let key_file = std::fs::read(homes.home(name).join("identity.key")).unwrap();
            let said = homes.said(name);
            let contacts = homes.run(name, &["contacts"]);
            assert!(contacts.status.success(), "{version}: {}", text(&contacts));
            // "bob              25b6 f8a3 ..." as the old version printed it
            let known: Vec<&str> = said.lines().filter(|line| line.contains("    ")).collect();
            assert_eq!(known.len(), if name == "alice" { 2 } else { 1 });
            for line in known {
                assert!(text(&contacts).contains(line), "{version}: {line} is not in {}", text(&contacts));
            }
            let listed = homes.run(name, &["group"]);
            assert!(said.contains(groups) && text(&listed).contains(groups), "{version}: {}", text(&listed));

            let identity = homes.store(name).unlock(PASSPHRASE.as_bytes()).unwrap();
            assert_eq!(identity.public().fingerprint(), homes.safety_number(name), "{version}");
            assert_eq!(std::fs::read(homes.home(name).join("identity.key")).unwrap(), key_file, "{version}: opening changes no key");
            KeyFile::parse(&key_file).unwrap();
        }
    }
}

#[test]
fn settings_and_the_address_on_tor_are_kept() {
    for version in DIRECT {
        let homes = Homes::of(version);
        for name in ["alice", "bob"] {
            let store = homes.store(name);
            store.unlock(PASSPHRASE.as_bytes()).unwrap();
            let own = store.direct().unwrap().expect("they had an address");
            assert!(own.host.starts_with(name), "{version}: {own}");
            // Friends pinned this certificate: it must still be the one the inbox shows.
            let inbox = homes.home(name).join("inbox");
            let (certificate, _) = chatty::tls::ensure_certificate(&inbox, &own.host).unwrap();
            assert_eq!(own.fingerprint, Some(certificate_fingerprint(&certificate).unwrap()), "{version}: {name}");
        }
        let store = homes.store("alice");
        store.unlock(PASSPHRASE.as_bytes()).unwrap();
        // Switched off in 0.5.0 and 0.6.0; what you do not let Chatty look at stays so.
        let looks = version == "0.4.2";
        assert_eq!((store.watch().unwrap(), store.devices().unwrap()), (looks, looks), "{version}");
        let bridges = store.bridges().unwrap();
        assert_eq!(bridges.is_some_and(|text| text.contains("obfs4 192.0.2.1:443")), version == "0.6.0", "{version}");
    }
}

#[test]
fn who_used_a_relay_is_told_what_to_do() {
    let homes = Homes::of(RELAY);
    for args in [["chat"], ["invite"]] {
        let output = homes.run("alice", &args);
        assert!(!output.status.success());
        assert!(text(&output).contains("chatty direct on"), "{}", text(&output));
    }
    let chat = text(&homes.run("alice", &["chat"]));
    assert!(chat.contains("no relays any more"), "{chat}");
}

/// A code from then is refused, and says what to ask for instead. It changes nothing.
#[test]
fn an_older_code_is_refused() {
    for version in every_version() {
        let homes = Homes::of(version);
        let before = files(&homes.home("alice"));
        let said = homes.said("bob");
        let refused = homes.run("alice", &["add", "--yes", said.lines().next().unwrap()]);
        assert!(!refused.status.success() && text(&refused).contains("newest Chatty"), "{version}: {}", text(&refused));
        assert_eq!(files(&homes.home("alice")), before, "{version}");
    }
}

/// Whatever is wrong with a home, it is left as it was: it may still be mended, or be all there is.
#[test]
fn what_cannot_be_opened_is_left_alone() {
    type Damage = (&'static str, fn(&Path), &'static str);
    fn change(path: PathBuf, how: impl FnOnce(&mut Vec<u8>)) {
        let mut data = std::fs::read(&path).unwrap();
        how(&mut data);
        std::fs::write(path, data).unwrap();
    }
    let damages: [Damage; 7] = [
        ("another passphrase", |_| (), "four boats under moss"),
        ("a list cut short", |home| change(home.join("store.json"), |data| data.truncate(data.len() / 2)), PASSPHRASE),
        ("an empty list", |home| change(home.join("store.json"), Vec::clear), PASSPHRASE),
        (
            "a changed list",
            |home| {
                change(home.join("store.json"), |data| {
                    let at = data.len() / 2;
                    data[at] = if data[at] == b'A' { b'B' } else { b'A' };
                })
            },
            PASSPHRASE,
        ),
        ("a key cut short", |home| change(home.join("identity.key"), |data| data.truncate(100)), PASSPHRASE),
        ("no key", |home| std::fs::remove_file(home.join("identity.key")).unwrap(), PASSPHRASE),
        ("no list", |home| std::fs::remove_file(home.join("store.json")).unwrap(), PASSPHRASE),
    ];
    // The oldest and the newest: each look costs a slow key derivation.
    for version in [RELAY, "0.6.0"] {
        for (what, damage, passphrase) in &damages {
            let homes = Homes::of(version);
            let home = homes.home("alice");
            damage(&home);
            let before = files(&home);
            for args in [["contacts"], ["chat"], ["setup"]] {
                let output = run(homes.command("alice", &args), passphrase);
                assert!(!output.status.success(), "{version}, {what}: {args:?} went on:\n{}", text(&output));
                assert!(text(&output).contains("error: "), "{version}, {what}: {args:?} says nothing:\n{}", text(&output));
                assert_eq!(files(&home), before, "{version}, {what}: {args:?} changed files");
            }
        }
    }
}

/// An older list, signed by the old version itself, is no way around the keyring's memory of the newest.
#[test]
fn an_older_list_put_back_is_refused_until_you_say_so() {
    for version in every_version() {
        let homes = Homes::of(version);
        let home = homes.home("alice");
        let anchor = MemoryAnchor::default();
        let open = || KeyStore::with_anchor(&home, Box::new(anchor.clone()));
        open().unlock(PASSPHRASE.as_bytes()).unwrap(); // the first look, with a keyring there now
        std::fs::copy(fixtures(version).join("alice.older.json"), home.join("store.json")).unwrap();
        let before = files(&home);
        let refused = open().unlock(PASSPHRASE.as_bytes()).unwrap_err().to_string();
        assert!(refused.contains("chatty reanchor"), "{version}: {refused}");
        assert_eq!(files(&home), before, "{version}");

        let store = open();
        store.reanchor(PASSPHRASE.as_bytes()).unwrap();
        assert_eq!(store.group("friends").unwrap().unwrap(), ["bob"], "{version}: as it was before carol joined");
        assert_eq!(store.contacts().unwrap().len(), 2, "{version}");
    }
}

/// After the upgrade, friends swap codes and go on: same names, same safety numbers, same groups.
/// Those who had no address yet get one.
#[cfg(unix)]
#[test]
fn friends_swap_new_codes_and_keep_everything_else() {
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    for version in every_version() {
        let homes = Homes::of(version);
        let tor = runtime.block_on(fake_tor::FakeTor::start());
        let network = homes.dir.path().join("network");
        std::fs::create_dir(&network).unwrap();
        let command_on_tor = |name: &str, args: &[&str]| {
            let mut command = homes.command(name, args);
            command
                .env("CHATTY_TOR", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/fake-tor.sh"))
                .env("CHATTY_TEST_ONION", fake_tor::onion(name))
                .env("CHATTY_TEST_TOR", &network)
                .env("CHATTY_TEST_SOCKS", tor.address().port().to_string());
            command
        };
        let on_tor = |name: &str, args: &[&str]| run(command_on_tor(name, args), &homes.typed(name));
        let mut codes = vec![];
        for name in ["alice", "bob"] {
            let on = on_tor(name, &["direct", "on"]);
            assert!(on.status.success(), "{version}: {}", text(&on));
            let said = text(&on);
            // Codes are signed since 0.7, and hold the key a friend finds you with: everybody needs new ones.
            for friend in if name == "alice" { &["bob", "carol"][..] } else { &["alice"] } {
                assert!(asks_for_code_of(&said, friend), "{version}: {said}");
            }
            codes.push(said.lines().find(|line| is_code(line)).unwrap_or_else(|| panic!("no code in {said}")).to_owned());
        }
        for (name, friend, code) in [("alice", "bob", &codes[1]), ("bob", "alice", &codes[0])] {
            let added = on_tor(name, &["add", "--yes", code]);
            assert!(added.status.success(), "{version}: {}", text(&added));
            let now = text(&on_tor(name, &["direct"]));
            assert!(!asks_for_code_of(&now, friend), "{version}: {now}");
            let store = homes.store(name);
            store.unlock(PASSPHRASE.as_bytes()).unwrap();
            assert_eq!(store.contact(friend).unwrap().unwrap().fingerprint(), homes.safety_number(friend), "{version}");
            assert_eq!(store.inbox(friend).unwrap().unwrap().host, fake_tor::onion(friend), "{version}");
            assert_eq!(store.groups().unwrap().len(), 1, "{version}");
            // Only the friend whose new code was added may find this inbox.
            let access = store.access(&store.snapshot().unwrap()).unwrap();
            assert_eq!(access.friends, [Invite::decode(code).unwrap().client].into(), "{version}");
            // Bridges need a helper that the stand-in Tor lacks: with them kept, no Tor starts.
            assert!(on_tor(name, &["bridges", "off"]).status.success());
            // The inbox opens with the certificate and the onion keys that the old version made.
            let chat = run(command_on_tor(name, &["chat"]), &format!("{}\n/quit", homes.typed(name)));
            assert!(chat.status.success() && text(&chat).contains(&format!("chatting over Tor as {name}")), "{version}: {}", text(&chat));
        }
    }
}

/// An invite code of any version, alone on its line.
#[cfg(unix)]
fn is_code(line: &str) -> bool {
    line.strip_prefix("chatty")
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(version, rest)| version.parse::<u32>().is_ok() && rest.len() > 40 && !rest.contains(' '))
}

/// Whether some line says that a new code of `name` is needed.
#[cfg(unix)]
fn asks_for_code_of(said: &str, name: &str) -> bool {
    let names = |line: &str| line.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| word == name);
    said.lines().any(|line| line.contains("invite code") && names(line))
}
