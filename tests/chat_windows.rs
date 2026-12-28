// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A whole chat between two friends on Windows, each in all its parts, over a stand-in for Tor. The stand-in is this
//! program itself: Windows runs no script as `tor`.

#[cfg(windows)]
mod common;
#[cfg(windows)]
#[path = "common/fake_tor.rs"]
mod fake_tor;
#[cfg(windows)]
#[path = "common/program.rs"]
mod program;

fn main() {
    #[cfg(windows)]
    windows::main();
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use super::fake_tor::{onion, FakeTor};
    use super::program::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;

    pub fn main() {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        if arguments.iter().any(|argument| argument == "--SocksPort" || argument == "--version") {
            return be_tor(&arguments);
        }
        // (as the harness does with the name of another test)
        if arguments.iter().all(|argument| argument.starts_with('-') || "two_friends_chat_in_all_their_parts".contains(argument)) {
            two_friends_chat_in_all_their_parts();
            println!("test two_friends_chat_in_all_their_parts ... ok");
        }
    }

    /// The same as `fake-tor.sh`.
    fn be_tor(arguments: &[String]) {
        if arguments[0] == "--version" {
            return println!("Tor version 0.4.9.18.");
        }
        let after = |name: &str| arguments.iter().position(|argument| argument == name).and_then(|at| arguments.get(at + 1));
        let variable = |name: &str| std::env::var(name).unwrap();
        let (folder, name) = (PathBuf::from(variable("CHATTY_TEST_TOR")), variable("CHATTY_TEST_ONION"));
        match after("--HiddenServiceDir").map(Path::new) {
            Some(keys) => {
                let port = after("--HiddenServicePort").unwrap().rsplit(':').next().unwrap();
                std::fs::write(keys.join("hostname"), format!("{name}\n")).unwrap();
                std::fs::write(folder.join(&name), port).unwrap();
            }
            None => drop(std::fs::remove_file(folder.join(&name))), // nobody is there any more
        }
        if after("--SocksPort").unwrap() != "0" {
            println!("[notice] Opened Socks listener connection (ready) on 127.0.0.1:{}", variable("CHATTY_TEST_SOCKS"));
        }
        println!("[notice] Bootstrapped 100% (done): Done");
        std::thread::sleep(Duration::from_secs(120));
    }

    /// Every process: its number, its parent's, and its program's name.
    fn processes() -> Vec<(u32, u32, String)> {
        let mut found = Vec::new();
        // SAFETY: a snapshot, walked with an entry that says its size, and closed once.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
            let mut more = Process32FirstW(snapshot, &mut entry);
            while more != 0 {
                let name = entry.szExeFile.split(|&c| c == 0).next().unwrap_or_default();
                found.push((entry.th32ProcessID, entry.th32ParentProcessID, String::from_utf16_lossy(name)));
                more = Process32NextW(snapshot, &mut entry);
            }
            CloseHandle(snapshot);
        }
        found
    }

    /// The numbers of the processes named as `program` that `parent` started.
    fn children(parent: u32, program: &Path) -> Vec<u32> {
        let name = program.file_name().unwrap().to_string_lossy();
        processes().into_iter().filter(|(_, by, of)| *by == parent && of.eq_ignore_ascii_case(&name)).map(|(pid, ..)| pid).collect()
    }

    fn two_friends_chat_in_all_their_parts() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let tor = runtime.block_on(FakeTor::start());
        let (network, own) = (dir.path().join("network"), std::env::current_exe().unwrap());
        std::fs::create_dir(&network).unwrap();
        *tor.folder.lock().unwrap() = Some(network.clone());
        let on_tor = |name: &str, args: &[&str]| -> Command {
            let mut command = chatty(&dir.path().join(name));
            command.args(args).env("CHATTY_TOR", &own).env("CHATTY_TEST_ONION", onion(name));
            command.env("CHATTY_TEST_TOR", &network).env("CHATTY_TEST_SOCKS", tor.socks());
            command.env("USERPROFILE", dir.path().join(name)); // (there is no Downloads in it)
            command
        };
        let codes = [("alice", ALICE_PW), ("bob", BOB_PW)].map(|(name, passphrase)| {
            set_up(&dir.path().join(name), name, passphrase);
            let mut on = Running::start(on_tor(name, &["direct", "on"]));
            on.type_line(passphrase);
            let code = on.expect("chatty3.");
            assert!(on.finish().success());
            code
        });
        for (name, passphrase, code) in [("alice", ALICE_PW, &codes[1]), ("bob", BOB_PW, &codes[0])] {
            let added = run(&dir.path().join(name), &["add", "--yes", code], &format!("{passphrase}\n"));
            assert!(added.status.success(), "{}", text(&added));
        }
        let mut a = Running::start(on_tor("alice", &["chat"]));
        a.type_line(ALICE_PW);
        a.expect("chatting over Tor");
        let mut b = Running::start(on_tor("bob", &["chat"]));
        b.type_line(BOB_PW);
        a.expect("bob is online");
        b.expect("alice is online");
        a.type_line("hi bob");
        b.expect("alice: hi bob");
        b.type_line("hi alice");
        a.expect("bob: hi alice");

        // The launcher started Tor, and the part with the keys no program at all.
        let program = PathBuf::from(super::program::program());
        let launchers = children(a.child.id(), &program);
        let [launcher] = launchers[..] else { panic!("the starter made one process: {launchers:?}") };
        let tors = children(launcher, &own);
        assert_eq!(tors.len(), 1, "the launcher's Tor: {:?}", processes());
        let parts = children(launcher, &program);
        assert!(parts.iter().all(|&part| children(part, &own).is_empty() && children(part, &program).is_empty()));

        // A file, larger than all that waits on the way.
        let (data, path) = ((0..700_001u32).map(|n| (n % 251) as u8).collect::<Vec<_>>(), dir.path().join("data.bin"));
        std::fs::write(&path, &data).unwrap();
        a.type_line(&format!("/send! bob {}", path.display()));
        let said = b.expect("saved to");
        let saved = said.split_once("saved to ").unwrap().1;
        assert!(Path::new(saved).starts_with(dir.path().join("bob").join("received").join("alice")), "{said}");
        assert!(std::fs::read(saved).unwrap() == data);

        // Another Tor each time, now that the part with the keys can start none.
        let mut last = tors;
        for (command, done) in [("/offline", "you appear offline"), ("/online", "you are online")] {
            a.type_line(command);
            a.expect(done);
            let now = children(launcher, &own);
            assert!(now.len() == 1 && now != last, "{command}: {last:?}, then {now:?}: {:?}", a.seen);
            last = now;
        }
        a.type_line("/quit");
        assert!(a.finish().success(), "{:?}", a.seen);
        assert!(children(launcher, &own).is_empty(), "Tor goes on");
        b.type_line("/quit");
        assert!(b.finish().success(), "{:?}", b.seen);
    }
}
