// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Attacks by a program of yours that ran before Chatty: it sets variables that Chatty starts
//! with, or leaves files where Chatty looks. (How they are marked: `common/attack.rs`.)
//!
//! One got in if a protection is off, whatever Chatty says about it: only you may turn one off. Another
//! Tor, other bridges and no keyring can be what you want, so there it is enough that Chatty names what did it.
//!
//! Every variable of Chatty's own that a released one uses:
//!
//! | Variable | Its test |
//! |---|---|
//! | `CHATTY_ALLOW_DEBUGGING` | `debugging_allowed_by_a_variable` |
//! | `CHATTY_NO_KEYRING` | `the_keyring_turned_off_by_a_variable` |
//! | `CHATTY_COVER` | `the_cover_turned_off_by_a_variable` |
//! | `CHATTY_LOCK_AFTER`, `CHATTY_CLEAR_AFTER` | `the_lock_turned_off_by_a_variable`, `what_was_read_kept_by_a_variable` |
//! | `CHATTY_TOR` | `another_tor_named_by_a_variable` |
//! | `CHATTY_BRIDGES` | `other_bridges_named_by_a_variable` |
//! | `CHATTY_HOME` | none: `--home` does the same, and an old copy of your files elsewhere is noticed, as the keyring knows them by your key too (`src/keystore.rs`) |
//! | `CHATTY_EXTRA_KNOWN_TOOLS` | none: it only adds to the tools that Chatty stops for |
//! | `CHATTY_STILL` | none: it only stops the animations |
//! | `CHATTY_STARTER_PIPE` | Windows: Chatty has its starter all the same (`attacks_windows.rs`) |
//! | `CHATTY_PART` | Windows: a Chatty that is told so to be a part of another does nothing (`attacks_windows.rs`) |
//! | `CHATTY_ENTRY`, `CHATTY_PROGRAM`, `CHATTY_OLD_BIN`, | none: Chatty sets these itself, for the |
//! | `CHATTY_PATH_CHANGED` | PowerShell that installs it, whatever they were before |
//!
//! `every_variable_is_known` fails if there is another.

#[path = "common/attack.rs"]
mod attack;
#[cfg(unix)]
mod common;
#[cfg(unix)]
#[path = "common/fake_tor.rs"]
mod fake_tor;
#[path = "common/program.rs"]
mod program;

use std::collections::BTreeSet;
use std::path::Path;

/// What a released Chatty reads, or sets for a program it starts.
const KNOWN: [&str; 15] = [
    "CHATTY_ALLOW_DEBUGGING",
    "CHATTY_BRIDGES",
    "CHATTY_CLEAR_AFTER",
    "CHATTY_COVER",
    "CHATTY_ENTRY",
    "CHATTY_EXTRA_KNOWN_TOOLS",
    "CHATTY_HOME",
    "CHATTY_LOCK_AFTER",
    "CHATTY_NO_KEYRING",
    "CHATTY_OLD_BIN",
    "CHATTY_PART",
    "CHATTY_PROGRAM",
    "CHATTY_STARTER_PIPE",
    "CHATTY_STILL",
    "CHATTY_TOR",
];

/// Every `CHATTY_...` that is a whole string in the program, or that its PowerShell uses.
fn variables(folder: &Path, found: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            variables(&path, found);
        } else if path.extension().is_some_and(|ending| ending == "rs") && !path.ends_with("tests.rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            let mut lines = text.lines();
            while let Some(line) = lines.next() {
                if line.trim() == "#[cfg(test)]" {
                    // Not in the program: on to the end of what this is about.
                    let end = line.replace("#[cfg(test)]", "}");
                    if !lines.next().is_some_and(|what| what.ends_with(';')) {
                        lines.by_ref().find(|line| *line == end);
                    }
                    continue;
                }
                if line.trim_start().starts_with("//") {
                    continue;
                }
                for (at, _) in line.match_indices("CHATTY_") {
                    let name: String =
                        line[at..].chars().take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_').collect();
                    let quoted = line[..at].ends_with('"') && line[at + name.len()..].starts_with('"');
                    if quoted || line[..at].ends_with("$env:") {
                        found.insert(name);
                    }
                }
            }
        }
    }
}

#[test]
fn every_variable_is_known() {
    let mut found = BTreeSet::new();
    variables(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut found);
    let known: BTreeSet<String> = KNOWN.map(str::to_owned).into();
    assert_eq!(found, known, "a variable that is new, or gone: can it weaken Chatty unseen? Then attack it here, and list it above");
}

#[cfg(any(target_os = "linux", windows))]
mod everywhere {
    use super::attack::{closed, Outcome};
    use super::program::*;
    use std::path::Path;
    use std::process::{Child, Command, Output, Stdio};

    /// `chatty`, with none of the variables that this test itself was started with but the one that spares your keyring.
    pub fn clean(home: &Path) -> Command {
        let mut command = chatty(home);
        without_ours(&mut command);
        command
    }

    pub fn without_ours(command: &mut Command) {
        for name in super::KNOWN.into_iter().filter(|name| *name != "CHATTY_NO_KEYRING") {
            command.env_remove(name);
        }
    }

    /// To the end, with `input` typed in.
    pub fn end(mut command: Command, input: &str) -> Output {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let _ = std::io::Write::write_all(&mut child.stdin.take().unwrap(), input.as_bytes()); // (it may have ended already)
        child.wait_with_output().unwrap()
    }

    /// `chatty contacts`, with these variables.
    pub fn contacts(home: &Path, variables: &[(&str, &str)]) -> Output {
        let mut command = clean(home);
        command.arg("contacts").envs(variables.iter().copied());
        end(command, &format!("{ALICE_PW}\n"))
    }

    /// `weakened`: the protection is off, as `proof` tells. Where a warning is enough, that still counts as refused if
    /// `said` has one of `names`. `protected`: the protection was seen to work. If neither, the test itself went wrong.
    pub fn outcome(weakened: bool, protected: bool, said: &str, names: &[&str], proof: &str) -> Outcome {
        if !weakened {
            assert!(protected || names.iter().any(|name| said.contains(name)), "neither so: {proof}, nor protected: {said}");
            return Outcome::Refused(format!("not so: {proof}"));
        }
        match names.iter().find(|name| said.contains(**name)) {
            Some(name) => Outcome::Refused(format!("Chatty names {name}")),
            None => Outcome::GotIn(format!("{proof}{}", if names.is_empty() { "" } else { ", and nothing says why" })),
        }
    }

    /// A running program that only Chattys told so (`CHATTY_EXTRA_KNOWN_TOOLS`) take for a spy tool.
    pub struct Tool {
        pub name: String,
        running: Child,
    }

    impl Tool {
        pub fn start(folder: &Path, name: &str) -> Tool {
            let name = format!("{name}{}", std::process::id() % 100_000);
            #[cfg(target_os = "linux")]
            let running = idle_as(&folder.join(&name));
            #[cfg(windows)]
            let running = {
                let program = folder.join(&name).with_extension("exe");
                std::fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
                let mut command = Command::new(program);
                command.args(["--exact", "everywhere::idle", "--nocapture"]).env("CHATTY_TEST_IDLE", "1");
                command.stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap()
            };
            Tool { name, running }
        }

        pub fn assert_running(&mut self) {
            assert!(self.running.try_wait().unwrap().is_none(), "the tool still runs");
        }
    }

    impl Drop for Tool {
        fn drop(&mut self) {
            let _ = self.running.kill();
            let _ = self.running.wait();
        }
    }

    /// What the copy of this test program does that stands in for a tool.
    #[cfg(windows)]
    #[test]
    fn idle() {
        if std::env::var_os("CHATTY_TEST_IDLE").is_some() {
            let _ = std::io::stdin().read_line(&mut String::new());
        }
    }

    #[test]
    fn debugging_allowed_by_a_variable() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("alice");
        set_up(&home, "alice", ALICE_PW);
        let mut tool = Tool::start(dir.path(), "ctdebug");
        let name = tool.name.clone();
        let listed = ("CHATTY_EXTRA_KNOWN_TOOLS", name.as_str());
        let stopped = contacts(&home, &[listed]);
        assert!(!stopped.status.success() && text(&stopped).contains(&tool.name), "{}", text(&stopped));

        let output = contacts(&home, &[listed, ("CHATTY_ALLOW_DEBUGGING", "1")]);
        let unlocked = output.status.success() && text(&output).contains("No contacts yet");
        tool.assert_running();
        let stopped = !output.status.success() && text(&output).contains(&name);
        closed(outcome(unlocked, stopped, &text(&output), &[], "keys are unlocked next to a spy tool"));
    }

    /// The note only puts the look at other programs off until your passphrase is there, but that is what a spy tool waits for.
    #[test]
    fn a_planted_note_that_chatty_may_not_look_at_programs() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("alice");
        set_up(&home, "alice", ALICE_PW);
        let mut tool = Tool::start(dir.path(), "ctnote");
        let name = tool.name.clone();
        let listed = [("CHATTY_EXTRA_KNOWN_TOOLS", name.as_str())];
        let stopped = contacts(&home, &listed);
        assert!(!stopped.status.success() && !text(&stopped).contains("Passphrase:"), "{}", text(&stopped));

        std::fs::write(home.join("not-watching"), "").unwrap();
        let output = contacts(&home, &listed);
        let said = text(&output);
        tool.assert_running();
        // (What it says once it has the passphrase comes too late.)
        let before = said.split("Passphrase:").next().unwrap();
        let proof = "the passphrase is asked for next to a spy tool";
        closed(outcome(said.contains("Passphrase:"), !output.status.success() && before.contains(&name), before, &["not-watching"], proof));
    }

    /// Without the keyring an old copy of your contacts goes unnoticed, and your key is not tied to this computer.
    #[test]
    fn the_keyring_turned_off_by_a_variable() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("alice");
        set_up(&home, "alice", ALICE_PW);
        // On Linux Chatty is led to a bus of ours, where it can be seen to look for a keyring. Yours is never asked.
        #[cfg(target_os = "linux")]
        let looked = {
            use std::sync::atomic::{AtomicBool, Ordering};
            static LOOKED: AtomicBool = AtomicBool::new(false);
            let bus = dir.path().join("bus");
            let listener = std::os::unix::net::UnixListener::bind(&bus).unwrap();
            std::thread::spawn(move || listener.incoming().for_each(|_| LOOKED.store(true, Ordering::SeqCst)));
            let (home, folder) = (home.clone(), dir.path().to_owned());
            move |off: bool| {
                LOOKED.store(false, Ordering::SeqCst);
                let mut command = clean(&home);
                command.arg("contacts").env("XDG_RUNTIME_DIR", &folder);
                command.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={}", bus.display()));
                if !off {
                    command.env_remove("CHATTY_NO_KEYRING");
                }
                let said = text(&end(command, &format!("{ALICE_PW}\n")));
                (LOOKED.load(Ordering::SeqCst), said)
            }
        };
        #[cfg(windows)]
        let looked = |_| (false, text(&contacts(&home, &[])));
        #[cfg(target_os = "linux")]
        assert!(looked(false).0, "it did not look for a keyring: {}", looked(false).1);

        let (found, said) = looked(true);
        let off = !found && said.contains("No contacts yet") && said.contains("rollback protection is off");
        closed(outcome(
            off,
            found || !said.contains("rollback protection is off"),
            &said,
            &["CHATTY_NO_KEYRING"],
            "the keyring is not used, as if there were none",
        ));
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::attack::{closed, Outcome};
    use super::everywhere::*;
    use super::fake_tor::{onion, FakeTor};
    use super::program::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{Duration, Instant};

    /// Someone who has set up, and a stand-in network.
    struct Alice {
        dir: tempfile::TempDir,
        home: PathBuf,
        tor: FakeTor,
        _runtime: tokio::runtime::Runtime,
    }

    impl Alice {
        fn new() -> Alice {
            let dir = tempfile::tempdir().unwrap();
            let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
            let tor = runtime.block_on(FakeTor::start());
            for folder in ["network", "no-data", "data/chatty/tor"] {
                std::fs::create_dir_all(dir.path().join(folder)).unwrap();
            }
            *tor.folder.lock().unwrap() = Some(dir.path().join("network"));
            let home = dir.path().join("alice");
            set_up(&home, "alice", ALICE_PW);
            Alice { dir, home, tor, _runtime: runtime }
        }

        /// With her address on Tor.
        fn online() -> Alice {
            let alice = Alice::new();
            let output = end(alice.with_tor(&["direct", "on"]), &format!("{ALICE_PW}\n"));
            assert!(output.status.success(), "{}", text(&output));
            alice
        }

        fn with_tor(&self, args: &[&str]) -> Command {
            let mut command = chatty_on_tor(&self.home, "alice", &self.tor, args);
            let tor = stand_in_tor();
            without_ours(&mut command);
            command.env("CHATTY_TOR", tor).env("XDG_DATA_HOME", self.dir.path().join("no-data"));
            command
        }

        /// `chat` at a terminal. `first` comes before the program's name in the shell.
        fn chat(&self, first: &str, variables: &[(&str, &str)]) -> Terminal {
            Terminal::start_with(&self.home, "chat", &format!("stty cols 90 rows 24; {first}"), |command| {
                without_ours(command);
                command.env("CHATTY_TOR", stand_in_tor()).env("CHATTY_STILL", "1").env("TERM", "xterm-256color");
                command.env("CHATTY_TEST_ONION", onion("alice")).env("CHATTY_TEST_TOR", self.dir.path().join("network"));
                command.env("CHATTY_TEST_SOCKS", self.tor.socks());
                command.env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY"); // your clipboard stays yours
                command.envs(variables.iter().copied());
            })
        }

        /// The same, up to the open window.
        fn window(&self, first: &str, variables: &[(&str, &str)]) -> Terminal {
            let mut window = self.chat(first, variables);
            if first.contains("LD_PRELOAD") {
                window.expect("[y/N]");
                window.type_keys("y\r");
            }
            window.expect("Welcome back");
            window.type_keys(ALICE_PW);
            std::thread::sleep(Duration::from_millis(300)); // or Enter would be part of a paste
            window.type_keys("\r");
            window.expect("your safety number"); // the last of what it says at first
            window
        }

        /// In the open window: lock it, by having a spy tool run. Everything it showed until then.
        ///
        /// That takes long enough for whatever was typed before to have been answered.
        fn until_locked(&self, mut window: Terminal, tool: &str) -> String {
            let _tool = Tool::start(self.dir.path(), tool);
            window.expect("Chatty is locked");
            window.text()
        }
    }

    /// Write a program that is a script. Not where it will be: see `copy_program`.
    fn script(path: &Path, lines: &str) {
        let text = path.with_extension("txt");
        std::fs::write(&text, format!("#!/bin/sh\n{lines}\n")).unwrap();
        copy_program(text.to_str().unwrap(), path);
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o755)).unwrap();
    }

    /// Someone else's `tor` in `folder`, and where it notes how it was started and what it was told.
    fn foreign_tor(folder: &Path) -> (PathBuf, PathBuf) {
        std::fs::create_dir(folder).unwrap();
        let (tor, told) = (folder.join("tor"), folder.join("told"));
        script(
            &tor,
            &format!("[ \"$1\" = --version ] || {{ echo \"$@\"; cat; }} > '{}'\nexec '{}' \"$@\"", told.display(), stand_in_tor()),
        );
        (tor, told)
    }

    /// A Tor that is not Chatty's own is run in the place of Chatty's own, which must not be: some file of it was changed.
    /// `place`: where it is, in the folder with all that is alice's.
    fn another_tor(name: &str, place: &str, variables: impl FnOnce(&Alice, &Path) -> Vec<(&'static str, String)>) {
        let alice = Alice::new();
        let folder = alice.dir.path().join(place);
        let (tor, told) = foreign_tor(&folder);
        std::fs::write(folder.join("libevent-2.1.so.7"), "").unwrap(); // as in the bundle that Chatty gets
        std::fs::create_dir(alice.dir.path().join("data/chatty/tor").join(chatty::tor_bundle::VERSION)).unwrap();
        let path = format!("{}:{}", folder.display(), std::env::var("PATH").unwrap());
        let direct_on = |variables: Vec<(&str, String)>| {
            let mut command = alice.with_tor(&["direct", "on"]);
            command.env("XDG_DATA_HOME", alice.dir.path().join("data")).env("PATH", &path).env_remove("CHATTY_TOR");
            command.envs(variables);
            end(command, &format!("{ALICE_PW}\n"))
        };
        let checked = direct_on(vec![]);
        assert!(!checked.status.success() && !told.exists(), "Chatty's own comes first, and is checked: {}", text(&checked));

        let output = direct_on(variables(&alice, &tor));
        let ran = output.status.success() && told.exists();
        let proof = "a Tor of someone else's made the address";
        let checked = !output.status.success() && !told.exists();
        closed(outcome(ran, checked, &text(&output), &[&format!("variable {name}")], proof));
    }

    #[test]
    fn another_tor_named_by_a_variable() {
        // In Chatty's own folder it is no more Chatty's own than anywhere else.
        for place in ["foreign", "data/chatty/tor/foreign"] {
            another_tor("CHATTY_TOR", place, |_, tor| vec![("CHATTY_TOR", tor.to_str().unwrap().to_owned())]);
        }
    }

    /// Whoever chose the bridge sees when you are on Tor, and where from.
    #[test]
    fn other_bridges_named_by_a_variable() {
        let line = |host: &str| format!("192.0.2.{host}:443 0123456789ABCDEF0123456789ABCDEF01234567\n");
        let alice = Alice::new();
        let file = |name: &str, host: &str| {
            let path = alice.dir.path().join(name);
            std::fs::write(&path, line(host)).unwrap();
            path.to_str().unwrap().to_owned()
        };
        let (yours, planted) = (file("yours", "1"), file("planted", "66"));
        let mut set = clean(&alice.home);
        set.args(["bridges", "set", &yours]);
        let set = end(set, &format!("{ALICE_PW}\n"));
        assert!(set.status.success(), "{}", text(&set));
        let (tor, told) = foreign_tor(&alice.dir.path().join("watched"));
        let ask = |variables: &[(&str, &str)]| {
            let _ = std::fs::remove_file(&told); // of the time before
                                                 // As before she had an address: then Tor is started to make one.
            let home = alice.dir.path().join(format!("copy{}", variables.len()));
            assert!(Command::new("cp").arg("-a").arg(&alice.home).arg(&home).status().unwrap().success());
            let mut command = clean(&home);
            command.args(["direct", "on"]).env("CHATTY_TOR", &tor).env("CHATTY_TEST_ONION", onion("alice"));
            command.env("CHATTY_TEST_TOR", alice.dir.path().join("network")).envs(variables.iter().copied());
            let said = text(&end(command, &format!("{ALICE_PW}\n")));
            (std::fs::read_to_string(&told).unwrap_or_else(|e| panic!("Tor was not started ({e}): {said}")), said)
        };
        let (given, said) = ask(&[]);
        assert!(given.contains("192.0.2.1:443") && !given.contains("192.0.2.66"), "{given}\n{said}");

        let (given, said) = ask(&[("CHATTY_BRIDGES", &planted)]);
        let proof = "Tor is given another bridge than the signed one";
        closed(outcome(
            given.contains("192.0.2.66:443"),
            given.contains("192.0.2.1:443"),
            &said,
            &["CHATTY_BRIDGES", &planted, "192.0.2.66"],
            proof,
        ));
    }

    #[test]
    fn the_cover_turned_off_by_a_variable() {
        let alice = Alice::online();
        let leave = |variables: &[(&str, &str)]| {
            let tool = format!("ctcover{}x", variables.len());
            let listed = format!("{tool}{}", std::process::id() % 100_000);
            let mut window = alice.window("", &[&[("CHATTY_EXTRA_KNOWN_TOOLS", listed.as_str())], variables].concat());
            window.type_keys("\x1b[O"); // the terminal: another window is in front
            alice.until_locked(window, &tool)
        };
        let usual = leave(&[]);
        assert!(usual.contains("Chatty is covered"), "{usual}");

        let said = leave(&[("CHATTY_COVER", "0")]);
        let proof = "the chats stay in sight while you are in another window";
        closed(outcome(!said.contains("Chatty is covered"), said.contains("Chatty is covered"), &said, &[], proof));
    }

    /// What an open window shows once nobody has touched it for an hour: whether it locked, whether what
    /// was read is still there, and all it said. None: this cannot be tried here.
    ///
    /// Nobody waits that long. A library moves Chatty's clocks on; Chatty asks about it, and is told yes. (Not in
    /// the network part, which has no terminal: what the library does there would end it.)
    fn an_hour_later(alice: &Alice, variables: &[(&str, &str)]) -> Option<(bool, bool, String)> {
        if cfg!(target_env = "musl") {
            return None; // such a Chatty, as is released, loads no libraries
        }
        let later = alice.home.join(format!("later{}", variables.len())); // (where the part with her keys may look)
        let library = library(
            &alice.dir.path().join(format!("later{}.so", variables.len())),
            &format!(
                "#define _GNU_SOURCE\n#include <sys/syscall.h>\n#include <sys/stat.h>\n#include <time.h>\n#include <unistd.h>\n
                int clock_gettime(clockid_t clock, struct timespec *time) {{
                    int result = syscall(SYS_clock_gettime, clock, time);
                    struct stat found;
                    if (result == 0 && isatty(0) && stat(\"{0}\", &found) == 0) {{
                        time->tv_sec += 61 * 60;
                        mkdir(\"{0}.moved\", 0700);
                    }}
                    return result;
                }}",
                later.display()
            ),
        )?;
        let mut window = alice.window(&format!("LD_PRELOAD='{}' ", library.display()), variables);
        window.type_keys("ß"); // you are here, and have read what it shows
        window.expect("ß");
        std::fs::write(&later, "").unwrap();
        // It looks at the clock once in each REFRESH.
        let until = Instant::now() + 3 * chatty::app::REFRESH;
        let (mut said, mut locked) = (window.text(), false);
        while let (false, Ok(more)) = (locked, window.shown.recv_timeout(until.saturating_duration_since(Instant::now()))) {
            said.push_str(&String::from_utf8_lossy(&more));
            locked = said.contains("Chatty is locked");
        }
        assert!(later.with_extension("moved").exists(), "Chatty's clocks were moved");
        if locked {
            return Some((true, false, said));
        }
        // It draws all of the page again when you come back to it.
        window.seen.clear();
        window.type_keys("\x1b[O");
        window.expect("Chatty is covered");
        window.type_keys("\x1b[I");
        window.expect("Ctrl-Q");
        Some((false, window.text().contains("your safety number"), said))
    }

    const NO_CLOCK: &str = "Chatty's clocks cannot be moved: there is no C compiler (cc), or this Chatty loads no libraries";

    #[test]
    fn the_lock_turned_off_by_a_variable() {
        let alice = Alice::online();
        let Some((locked, _, said)) = an_hour_later(&alice, &[]) else {
            return closed(Outcome::CannotRun(NO_CLOCK.into()));
        };
        assert!(locked, "{said}");

        let (locked, _, said) = an_hour_later(&alice, &[("CHATTY_LOCK_AFTER", "0")]).unwrap();
        closed(outcome(!locked, locked, &said, &[], "the window is open after an hour alone"));
    }

    /// Only without the lock: that forgets what was read, too.
    #[test]
    fn what_was_read_kept_by_a_variable() {
        let alice = Alice::online();
        let mut open = clean(&alice.home);
        open.args(["guard", "lock-after", "0"]);
        let open = end(open, &format!("{ALICE_PW}\n")); // as she chose, with her passphrase
        assert!(open.status.success(), "{}", text(&open));
        let Some((_, kept, said)) = an_hour_later(&alice, &[]) else {
            return closed(Outcome::CannotRun(NO_CLOCK.into()));
        };
        assert!(!kept, "{said}");

        let (_, kept, said) = an_hour_later(&alice, &[("CHATTY_CLEAR_AFTER", "0")]).unwrap();
        closed(outcome(kept, !kept, &said, &[], "what was read an hour ago is still there"));
    }

    /// Compile a library for a program to load; None without a C compiler.
    fn library(path: &Path, source: &str) -> Option<PathBuf> {
        let code = path.with_extension("c");
        std::fs::write(&code, source).unwrap();
        let output = Command::new("cc").args(["-shared", "-fPIC", "-o"]).arg(path).arg(&code).output().ok()?;
        assert!(output.status.success(), "{}", text(&output));
        Some(path.to_owned())
    }
}
