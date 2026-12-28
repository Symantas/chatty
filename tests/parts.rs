// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! A chat's processes, in the real program (Linux): what each has, and that none goes on without the others.
#![cfg(target_os = "linux")]

#[path = "common/fake_tor.rs"]
mod fake_tor;
#[path = "common/program.rs"]
mod program;

mod common {
    pub async fn until(mut done: impl FnMut() -> bool) -> bool {
        for _ in 0..1000 {
            if done() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        false
    }
}

use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

use program::*;

/// Alice in a chat, and Bob, in one too.
struct Chats {
    alice: Running,
    bob: Running,
    tor: fake_tor::FakeTor,
    _runtime: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

fn chats() -> Chats {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let tor = runtime.block_on(fake_tor::FakeTor::start());
    let network = dir.path().join("network");
    std::fs::create_dir(&network).unwrap();
    *tor.folder.lock().unwrap() = Some(network);
    let people = [("alice", ALICE_PW), ("bob", BOB_PW)];
    let codes = people.map(|(name, passphrase)| {
        set_up(&dir.path().join(name), name, passphrase);
        let mut on = Running::start(chatty_on_tor(&dir.path().join(name), name, &tor, &["direct", "on"]));
        on.type_line(passphrase);
        let code = on.expect("chatty3.");
        assert!(on.finish().success());
        code
    });
    for ((name, passphrase), code) in people.iter().zip(codes.iter().rev()) {
        assert!(run(&dir.path().join(name), &["add", "--yes", code], &format!("{passphrase}\n")).status.success());
    }
    let [mut alice, mut bob] = people.map(|(name, passphrase)| {
        let mut command = chatty_on_tor(&dir.path().join(name), name, &tor, &["chat"]);
        give_open(&mut command);
        command.env("HOME", dir.path()); // (no Downloads there: files go into Chatty's own folder)
        let mut chat = Running::start(command);
        chat.type_line(passphrase);
        chat.expect("chatting over Tor");
        chat
    });
    alice.expect("bob is online");
    bob.expect("alice is online");
    Chats { alice, bob, tor, _runtime: runtime, _dir: dir }
}

/// A number that is free in a test, and in Chatty.
const GIVEN: libc::c_int = 750;

/// Leave a connection open for the program, as a careless terminal does.
#[allow(unsafe_code)]
fn give_open(command: &mut std::process::Command) {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let (given, _) = std::os::unix::net::UnixStream::pair().unwrap();
    // SAFETY: only makes a system call on a socket that the closure owns.
    unsafe {
        command.pre_exec(move || if libc::dup2(given.as_raw_fd(), GIVEN) < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) })
    };
}

/// The key holder, the network part and the part that handles files of a chat.
fn parts_of(chat: &Running) -> [u32; 3] {
    let starter = chat.child.id();
    let children = std::fs::read_to_string(format!("/proc/{starter}/task/{starter}/children")).unwrap();
    let children: Vec<u32> = children.split_ascii_whitespace().map(|child| child.parse().unwrap()).collect();
    children.try_into().unwrap()
}

fn runs(pid: u32) -> bool {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.rsplit_once(')').is_some_and(|(_, rest)| !rest.trim_start().starts_with(['Z', 'X']))
}

fn soon(what: &str, mut done: impl FnMut() -> bool) {
    let asked = Instant::now();
    while !done() {
        assert!(asked.elapsed() < WAIT, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[allow(unsafe_code)]
fn signal(pid: u32, signal: libc::c_int) {
    // SAFETY: only sends a signal to a process that this test started.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, signal) }, 0);
}

/// Whether `wanted` is anywhere in the memory of `pid`. None: this user may not look.
fn has(pid: u32, wanted: &[u8]) -> Option<bool> {
    let memory = std::fs::File::open(format!("/proc/{pid}/mem")).ok()?;
    let map = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    let found = map.lines().filter(|line| line.contains(" rw")).any(|line| {
        let (start, end) = line.split_once(' ').unwrap().0.split_once('-').unwrap();
        let (start, end) = (u64::from_str_radix(start, 16).unwrap(), u64::from_str_radix(end, 16).unwrap());
        // (in pieces: the parts that can't be read are left out)
        (start..end).step_by(1 << 20).any(|from| {
            let mut piece = vec![0u8; ((end - from) as usize).min((1 << 20) + wanted.len())];
            let read = memory.read_at(&mut piece, from).unwrap_or(0);
            piece[..read].windows(wanted.len()).any(|part| part == wanted)
        })
    });
    Some(found)
}

/// Nor does Tor get it.
#[test]
fn no_part_of_a_chat_keeps_what_chatty_was_given_open() {
    let chats = chats();
    let launcher = chats.alice.child.id();
    let all: Vec<u32> = children(launcher).into_iter().chain([launcher]).collect();
    assert!(all.len() >= 5, "its parts and Tor: {all:?}");
    let has = |pid: &u32| std::fs::symlink_metadata(format!("/proc/{pid}/fd/{GIVEN}")).is_ok();
    assert_eq!(all.iter().filter(|pid| has(pid)).count(), 0);
    // (this would see it)
    let mut command = std::process::Command::new("sleep");
    give_open(command.arg("5"));
    let mut other = command.spawn().unwrap();
    assert!(has(&other.id()));
    other.kill().unwrap();
    other.wait().unwrap();
}

/// The system itself says that each of them is limited.
#[test]
fn the_parts_of_a_chat_are_limited() {
    let chats = chats();
    let [key_holder, network, files] = parts_of(&chats.alice);
    for part in [key_holder, network, files, chats.alice.child.id()] {
        for thread in std::fs::read_dir(format!("/proc/{part}/task")).unwrap() {
            let status = std::fs::read_to_string(thread.unwrap().path().join("status")).unwrap();
            assert!(status.contains("\nSeccomp:\t2\n") && status.contains("\nNoNewPrivs:\t1\n"), "{status}");
        }
    }
}

#[test]
fn the_other_parts_have_no_terminal_no_files_and_nothing_that_you_say() {
    let mut chats = chats();
    let [key_holder, network, files] = parts_of(&chats.alice);
    chats.alice.type_line("/to bob");
    // (put together here, so that no program holds it but by being told)
    let said = ["what only ", "bob may read"].concat();
    chats.alice.type_line(&said);
    chats.bob.expect(&said);

    for part in [network, files] {
        let session = std::fs::read_to_string(format!("/proc/{part}/stat")).unwrap();
        let fields: Vec<&str> = session.rsplit_once(')').unwrap().1.split_ascii_whitespace().collect();
        assert_eq!((fields[3], fields[4]), (part.to_string().as_str(), "0"), "its session is its own, without a terminal");
        let Ok(open) = std::fs::read_dir(format!("/proc/{part}/fd")) else { return eprintln!("skipped: only root may look into Chatty") };
        let open: Vec<(String, String)> = open
            .map(|entry| entry.unwrap())
            .filter_map(|entry| {
                Some((entry.file_name().into_string().unwrap(), std::fs::read_link(entry.path()).ok()?.display().to_string()))
            })
            .collect();
        for (number, what) in &open {
            let standard = ["0", "1", "2"].contains(&number.as_str());
            let fine = if standard {
                what == "/dev/null"
            } else {
                ["socket:", "anon_inode:", "/proc", "/dev/null"].iter().any(|k| what.starts_with(k))
            };
            assert!(fine, "it has {what} open, as {number}: {open:?}");
        }
    }
    // Nor does the key holder have a connection to anyone: each of its sockets is between two of Chatty's processes.
    let named: Vec<String> = std::fs::read_to_string("/proc/net/unix")
        .unwrap()
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace().skip(6);
            Some((fields.next()?.to_owned(), fields.next()?)).map(|(inode, _)| format!("socket:[{inode}]"))
        })
        .collect();
    let ports = ["tcp", "tcp6"].map(|kind| std::fs::read_to_string(format!("/proc/net/{kind}")).unwrap_or_default()).concat();
    for entry in std::fs::read_dir(format!("/proc/{key_holder}/fd")).unwrap() {
        let Ok(what) = std::fs::read_link(entry.unwrap().path()) else { continue };
        let what = what.display().to_string();
        let Some(inode) = what.strip_prefix("socket:[").and_then(|rest| rest.strip_suffix(']')) else { continue };
        assert!(!named.contains(&what) && !ports.contains(&format!(" {inode} ")), "the key holder has a connection: {what}");
    }

    // (The launcher would see this look into the others, and Chatty would stop for it.)
    let launcher = chats.alice.child.id();
    signal(launcher, libc::SIGSTOP);
    for (what, secret) in [("the passphrase", ALICE_PW.as_bytes()), ("a message", said.as_bytes())] {
        for part in [network, files] {
            match has(part, secret) {
                Some(found) => assert!(!found, "{what} is in the memory of another part"),
                None => return eprintln!("skipped: only root may look into Chatty"),
            }
        }
    }
    assert_eq!(has(key_holder, b"bob"), Some(true), "this finds what is there");
    signal(launcher, libc::SIGCONT);
    assert!(chats.alice.finish().success());
    assert!(!runs(key_holder) && !runs(network) && !runs(files));
}

#[test]
fn no_part_of_a_chat_goes_on_without_the_others() {
    for which in ["the network part", "the part for files", "the key holder", "the launcher"] {
        let mut chats = chats();
        let [key_holder, network, files] = parts_of(&chats.alice);
        let launcher = chats.alice.child.id();
        let part = match which {
            "the network part" => network,
            "the part for files" => files,
            "the key holder" => key_holder,
            _ => launcher,
        };
        signal(part, libc::SIGKILL);
        if which == "the network part" {
            chats.alice.expect("the part of Chatty that speaks to the network has ended");
        }
        // (its input stays open: the end of that would end the chat)
        assert!(!chats.alice.child.wait().unwrap().success(), "{which}");
        if which == "the part for files" {
            chats.alice.expect("the part of Chatty that handles files");
        }
        soon(&format!("the others go on without {which}"), || [key_holder, network, files].into_iter().all(|part| !runs(part)));
        // And Bob is told, as when she leaves.
        chats.bob.expect("alice went offline");
    }
}

/// Nor without one that another program has stopped: it would look as if nobody wrote to you.
#[test]
fn a_chat_ends_when_one_of_its_parts_stands_still() {
    let (mut one, mut two) = (chats(), chats());
    let ([_, network, _], [_, _, files], launcher) = (parts_of(&one.alice), parts_of(&two.alice), one.bob.child.id());
    [network, files, launcher].into_iter().for_each(|part| signal(part, libc::SIGSTOP));
    // (`expect` waits no longer than they do)
    std::thread::sleep(Duration::from_secs(10));
    for (chat, silent) in [(&mut one.bob, "started it"), (&mut one.alice, "speaks to the network"), (&mut two.alice, "handles files")] {
        let silent = format!("that {silent} does nothing any more, as if another program had stopped it");
        // (The one that started it also looks at other programs, and that this has ended may be noticed first.)
        chat.expect_one_of(&[&silent, "the part of Chatty that watches for tampering was halted"]);
    }
    // (that one can't end, and with it the program that was started: the key holder said why, and does)
    signal(launcher, libc::SIGCONT);
    for mut chat in [one.alice, one.bob, two.alice] {
        assert!(!chat.child.wait().unwrap().success());
    }
}

/// With every limit on.
#[test]
fn files_go_from_one_friend_to_the_other() {
    let mut chats = chats();
    let (notes, folder) = (chats._dir.path().join("notes.txt"), chats._dir.path().join("bob").join("received"));
    let data: Vec<u8> = (0..700_001u32).map(|n| (n % 251) as u8).collect();
    std::fs::write(&notes, &data).unwrap();
    chats.alice.type_line(&format!("/send bob {}", notes.display()));
    chats.alice.expect("not sent: only JPEG, PNG and WebP photos can be cleaned");
    for name in ["file.txt", "file (1).txt"] {
        chats.alice.type_line(&format!("/send! bob {}", notes.display()));
        chats.alice.expect("NOT cleaned, as file.txt");
        chats.alice.expect("sent notes.txt to bob");
        chats.bob.expect(&format!("saved to {}", folder.join("alice").join(name).display()));
        assert_eq!(std::fs::read(folder.join("alice").join(name)).unwrap(), data);
    }
    chats.alice.type_line("/send! bob /nowhere/at-all.txt");
    chats.alice.expect("not sent: cannot read /nowhere/at-all.txt: No such file or directory");
    assert!(chats.alice.finish().success() && chats.bob.finish().success());
}

/// What a chat is for, with its parts limited: none of it asks the system for what a part may not do.
#[test]
fn a_chat_within_its_limits_does_all_it_should() {
    let Chats { mut alice, mut bob, tor, _dir: dir, _runtime } = chats();
    let (alice, bob) = (&mut alice, &mut bob);
    let send = |from: &mut Running, to: &mut Running, name: &str, friend: &str| {
        let sent: Vec<u8> = (0..700_000u32).map(|n| (n * 7 % 251) as u8).collect();
        let file = dir.path().join(name);
        std::fs::write(&file, &sent).unwrap();
        from.type_line(&format!("/to {friend}"));
        from.type_line(&format!("/send! {}", file.display()));
        let line = to.expect("saved to ");
        let received = line.split_once("saved to ").unwrap().1.trim();
        assert!(std::path::Path::new(received).starts_with(dir.path()), "{line}");
        assert!(std::fs::read(received).unwrap() == sent, "{name}");
    };
    send(alice, bob, "from-alice.bin", "bob");
    send(bob, alice, "from-bob.bin", "alice");
    // What is read from and written to her Chatty folder.
    for (says, answer) in [
        ("/contacts", "online"),
        ("/verify bob", "bob's safety number:"),
        ("/invite", "chatty3."),
        ("/newgroup both bob", "use 'chatty group create both bob' in a terminal"), // the chat has no key for it
    ] {
        alice.type_line(says);
        alice.expect(answer);
    }
    for (name, friend, passphrase) in [("alice", "bob", ALICE_PW), ("bob", "alice", BOB_PW)] {
        let made = run(&dir.path().join(name), &["group", "create", "both", friend], &format!("{passphrase}\n"));
        assert!(made.status.success(), "{}", text(&made));
    }
    for says in ["/to both", "/to bob"] {
        alice.type_line(says);
        alice.expect(says.trim_start_matches("/to "));
    }
    alice.type_line("/msg both to all of us");
    bob.expect("to all of us");
    alice.type_line("/offline");
    alice.expect("you appear offline");
    // Her Tor has ended, and with a real one all that came in through it.
    tor.cut(&fake_tor::onion("alice"));
    bob.expect("alice went offline");
    bob.seen.clear();
    alice.type_line("/online");
    bob.expect("alice is online");
    // Its Tor ends, and is started again: they find each other again.
    let launcher = alice.child.id();
    let her_tor = || {
        let is_tor = |pid: &u32| std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|said| said.starts_with(b"sleep\0"));
        children(launcher).into_iter().find(is_tor)
    };
    let first = her_tor().expect("the stand-in Tor");
    alice.seen.clear();
    signal(first, libc::SIGKILL);
    alice.expect("Tor runs again");
    assert_ne!(her_tor().unwrap(), first);
    talk(alice, bob, "hello again");
    talk(bob, alice, "and you");
    for chat in [alice, bob] {
        chat.type_line("/quit");
        assert!(chat.finish().success());
        assert!(!chat.seen.iter().any(|line| line.contains("never needs")), "{:?}", chat.seen);
    }
}

/// A friend can be removed and added while the chat runs, where the part with the keys starts Tor through the launcher.
#[test]
fn friends_come_and_go_within_the_limits() {
    let Chats { mut alice, mut bob, tor, _dir: dir, _runtime } = chats();
    bob.type_line("/invite");
    let code = bob.expect("chatty3.").trim().to_owned();
    assert!(alice.finish().success());
    bob.expect("alice went offline");
    let mut alice = Terminal::start_with(&dir.path().join("alice"), "chat --simple", "stty cols 200 rows 24; ", |command| {
        command
            .env("CHATTY_TOR", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/fake-tor.sh"))
            .env("CHATTY_TEST_ONION", fake_tor::onion("alice"))
            .env("CHATTY_TEST_TOR", dir.path().join("network"))
            .env("CHATTY_TEST_SOCKS", tor.socks())
            .env("HOME", dir.path())
            .env("TERM", "xterm-256color");
    });
    let enter = |alice: &mut Terminal, line: &str| {
        alice.type_keys(line);
        std::thread::sleep(Duration::from_millis(300)); // or Enter would be part of a paste
        alice.type_keys("\r");
    };
    alice.expect("Passphrase: ");
    enter(&mut alice, ALICE_PW);
    bob.expect("alice is online");
    // (one of them is nobody's)
    let may_find_her = dir.path().join("network").join(format!("{}.clients", fake_tor::onion("alice")));
    for (line, args, count) in
        [("/remove bob", vec!["remove-contact", "bob"], 1), (&*format!("/add {code}"), vec!["add", &code, "--yes"], 2)]
    {
        enter(&mut alice, line);
        alice.expect("this needs your passphrase");
        let done = run(&dir.path().join("alice"), &args, &format!("{ALICE_PW}\n"));
        assert!(done.status.success(), "{}", text(&done));
        soon("Tor knows who may find her", || std::fs::read_to_string(&may_find_her).is_ok_and(|keys| keys.lines().count() == count));
        alice.seen.clear();
    }
    enter(&mut alice, "/quit");
    let shown = alice.finish();
    assert!(!shown.contains("never needs"), "{shown}");
}

/// Nothing is said to a program that takes connections where Tor did, and you are told.
#[test]
fn a_chat_speaks_only_to_the_tor_that_it_started() {
    let Chats { mut alice, mut bob, tor, _dir: dir, _runtime } = chats();
    let place = dir.path().join("alice/inbox/tor/socks.sock");
    std::fs::remove_file(&place).unwrap();
    let other = std::os::unix::net::UnixListener::bind(&place).unwrap();
    bob.type_line("/quit");
    assert!(bob.finish().success());
    // Her connections end, and she looks for Bob again.
    for name in ["alice", "bob"] {
        tor.cut(&fake_tor::onion(name));
    }
    let (mut heard, mut connection) = (String::new(), other.accept().unwrap().0);
    std::io::Read::read_to_string(&mut connection, &mut heard).unwrap();
    assert_eq!(heard, "");
    alice.expect(&format!("another program (process {}) has taken the place of Chatty's Tor", std::process::id()));
    assert!(alice.finish().success());
}

/// Say `text` until it arrives. Friends who just found each other again may start their session over, and then a
/// message can be lost. (Whoever sent it is told.)
fn talk(from: &mut Running, to: &mut Running, text: &str) {
    let asked = Instant::now();
    while !to.seen.iter().any(|line| line.contains(text)) {
        assert!(asked.elapsed() < WAIT, "{text:?} never arrives: {:?} {:?}", from.seen, to.seen);
        from.type_line(text);
        std::thread::sleep(Duration::from_secs(1));
        to.seen.extend(to.lines.try_iter());
    }
}

/// The processes that any thread of `pid` started.
fn children(pid: u32) -> Vec<u32> {
    let threads = std::fs::read_dir(format!("/proc/{pid}/task")).unwrap().flatten();
    let lists = threads.filter_map(|thread| std::fs::read_to_string(thread.path().join("children")).ok());
    lists.flat_map(|list| list.split_ascii_whitespace().map(|child| child.parse().unwrap()).collect::<Vec<u32>>()).collect()
}

/// Only a chat speaks to the network: nothing else has a part for it.
#[test]
fn a_command_that_is_no_chat_has_no_network_part() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("alice");
    set_up(&home, "alice", ALICE_PW);
    let mut command = chatty(&home);
    command.args(["passphrase"]);
    let mut asks = Running::start(command);
    let starter = asks.child.id();
    let children = || std::fs::read_to_string(format!("/proc/{starter}/task/{starter}/children")).unwrap();
    soon("it does not start", || !children().trim().is_empty());
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(children().split_ascii_whitespace().count(), 1);
    assert!(!asks.finish().success());
}

/// Whatever ends the process with the window: the launcher gives you back the terminal as it was.
#[test]
fn the_terminal_is_usable_after_the_window_was_killed() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("alice");
    set_up(&home, "alice", ALICE_PW);
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let tor = runtime.block_on(fake_tor::FakeTor::start());
    let before = dir.path().join("before");
    let first = format!("stty cols 90 rows 24; stty -g > '{0}'; trap 'stty -g > \"{0}.after\"' EXIT; ", before.display());
    let mut window = Terminal::start_with(&home, "chat", &first, |command| {
        command
            .env("CHATTY_TOR", stand_in_tor())
            .env("CHATTY_TEST_ONION", fake_tor::onion("alice"))
            .env("CHATTY_TEST_TOR", dir.path())
            .env("CHATTY_TEST_SOCKS", tor.socks())
            .env("CHATTY_STILL", "1")
            .env("TERM", "xterm-256color");
    });
    window.expect("Welcome back");
    // script, a shell, the launcher, and the first process that it started
    let shell = children(window.child.id())[0];
    let launcher = children(shell)[0];
    let key_holder = std::fs::read_to_string(format!("/proc/{launcher}/task/{launcher}/children")).unwrap();
    signal(key_holder.split_ascii_whitespace().next().unwrap().parse().unwrap(), libc::SIGKILL);
    let said = window.finish();
    assert!(said.contains("\x1b[?1049l"), "it leaves the window");
    let settings = |file: &str| std::fs::read_to_string(file).unwrap();
    let before = before.display().to_string();
    assert_eq!(settings(&format!("{before}.after")), settings(&before));
}
