// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The `chatty` program itself, started and driven as a person or a script would.
//! (Needs `fake_tor.rs` beside it in the test program, on Unix.)
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

#[cfg(unix)]
use super::fake_tor;

pub const ALICE_PW: &str = "a tall green lamp sings";
pub const BOB_PW: &str = "four boats under moss";
pub const WAIT: Duration = Duration::from_secs(30);

/// The program to test. Another place for it, for a test that runs itself again as a
/// user who cannot reach this folder: `CHATTY_TEST_PROGRAM`.
pub fn program() -> String {
    std::env::var("CHATTY_TEST_PROGRAM").unwrap_or_else(|_| env!("CARGO_BIN_EXE_chatty").to_owned())
}

/// The stand-in for the `tor` program (`fake-tor.sh`), or a copy of it: `CHATTY_TEST_TOR_PROGRAM`.
pub fn stand_in_tor() -> String {
    std::env::var("CHATTY_TEST_TOR_PROGRAM").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/fake-tor.sh").to_owned())
}

pub fn chatty(home: &Path) -> Command {
    let mut command = Command::new(program());
    command.arg("--terminal").arg("--home").arg(home).env("CHATTY_NO_KEYRING", "1").env_remove("CHATTY_HOME");
    command.env_remove(LIBRARIES);
    command
}

/// cargo sets it for its tests; Chatty asks before it goes on with it.
pub const LIBRARIES: &str = "LD_LIBRARY_PATH";

/// Run `chatty --terminal --home home args...` with `input` typed in, to the end.
pub fn run(home: &Path, args: &[&str], input: &str) -> Output {
    let mut child = chatty(home).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // It may be done before it reads this (it refused at once): then nobody takes it.
    if let Err(e) = child.stdin.take().unwrap().write_all(input.as_bytes()) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    child.wait_with_output().unwrap()
}

pub fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr)
}

/// Set up, and an invite code with an address on Tor that nobody is at.
pub fn set_up(home: &Path, name: &str, passphrase: &str) -> String {
    use chatty::{
        invite::Invite,
        keystore::{KeyStore, NullAnchor, Relay},
    };
    let output = run(home, &["setup"], &format!("{name}\n{passphrase}\n{passphrase}\n"));
    assert!(output.status.success() && text(&output).contains("chatty direct on"), "{}", text(&output));
    let identity = KeyStore::with_anchor(home, Box::new(NullAnchor)).unlock(passphrase.as_bytes()).unwrap();
    let inbox = Relay::new("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", 7878, Some([7; 32])).unwrap();
    Invite::new(name, &identity, inbox, client(1)).encode()
}

/// A key to find an inbox with.
pub fn client(byte: u8) -> chatty::tor_auth::ClientKey {
    chatty::tor_auth::ClientSecret::new(|secret| *secret = [byte; 32]).public()
}

/// A program still running, whose output is read line by line as it comes.
pub struct Running {
    pub child: Child,
    pub stdin: Option<ChildStdin>,
    pub lines: Receiver<String>,
    pub seen: Vec<String>,
}

impl Running {
    pub fn start(mut command: Command) -> Running {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let (sender, lines) = channel();
        for stream in [Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>, Box::new(child.stderr.take().unwrap())] {
            let sender = sender.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { break };
                    if sender.send(line).is_err() {
                        break;
                    }
                }
            });
        }
        Running { stdin: child.stdin.take(), child, lines, seen: vec![] }
    }

    pub fn type_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(format!("{line}\n").as_bytes()).unwrap();
        stdin.flush().unwrap();
    }

    /// Wait for a line containing `text`; returns it.
    pub fn expect(&mut self, text: &str) -> String {
        self.expect_one_of(&[text])
    }

    /// Wait for a line containing any of `texts`; returns it.
    pub fn expect_one_of(&mut self, texts: &[&str]) -> String {
        let wanted = |line: &str| texts.iter().any(|text| line.contains(text));
        if let Some(line) = self.seen.iter().find(|line| wanted(line)) {
            return line.clone();
        }
        let deadline = Instant::now() + WAIT;
        loop {
            match self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(line) => {
                    self.seen.push(line.clone());
                    if wanted(&line) {
                        return line;
                    }
                }
                Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {
                    panic!("never saw {texts:?}; saw:\n{}", self.seen.join("\n"))
                }
            }
        }
    }

    /// Close its input and wait for it to end; its status.
    pub fn finish(&mut self) -> std::process::ExitStatus {
        self.stdin = None;
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "did not end:\n{}", self.seen.join("\n"));
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Copy a program to run it. Not by this process: a child that another test starts
/// meanwhile would have the copy open for writing for a moment, and then it cannot run.
#[cfg(unix)]
pub fn copy_program(from: &str, to: &Path) {
    assert!(Command::new("cp").arg(from).arg(to).status().unwrap().success());
}

/// A program at `path` that does nothing until it is killed: only its name counts.
///
/// It is a copy of the shell, waiting for a line that never comes. (Not of `sleep`: that is
/// one program with many others on some systems, and does nothing under another name.)
#[cfg(target_os = "linux")]
pub fn idle_as(path: &Path) -> Child {
    copy_program("/bin/sh", path);
    Command::new(path).args(["-c", "read line"]).stdin(Stdio::piped()).spawn().unwrap()
}

/// The program at a terminal, which `script` (util-linux) makes for it.
#[cfg(target_os = "linux")]
pub struct Terminal {
    pub child: Child,
    pub keys: ChildStdin,
    pub shown: Receiver<Vec<u8>>,
    pub seen: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl Terminal {
    pub fn start(home: &Path, args: &str) -> Terminal {
        Self::start_with(home, args, "", |_| {})
    }

    /// `chatty setup`, and no to "Turn on protection?": a yes would change this computer.
    pub fn set_up(home: &Path) -> Terminal {
        let mut terminal = Self::start_with(home, "setup", "", |_| {
            std::fs::remove_file(home.with_extension("data").join("chatty/protection-asked")).unwrap();
        });
        terminal.expect("Turn on protection?");
        terminal.type_keys("n\r");
        terminal.expect("Not now");
        terminal
    }

    /// `first` is run in the terminal before Chatty.
    pub fn start_with(home: &Path, args: &str, first: &str, configure: impl FnOnce(&mut Command)) -> Terminal {
        let command = format!("{first}'{}' --terminal --home '{}' {args}", program(), home.display());
        let mut script = Command::new("script");
        script.args(["-qec", &command, "/dev/null"]).env("CHATTY_NO_KEYRING", "1").env_remove("CHATTY_HOME").env_remove(LIBRARIES);
        // Asked already whether to turn protection on.
        let data = home.with_extension("data");
        std::fs::create_dir_all(data.join("chatty")).unwrap();
        std::fs::write(data.join("chatty/protection-asked"), "yes").unwrap();
        script.env("XDG_DATA_HOME", &data).env("CHATTY_TOR", data.join("no-tor"));
        configure(&mut script);
        let mut child = script.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let (sender, shown) = channel();
        let mut stream = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            let mut part = [0; 1024];
            while let Ok(count @ 1..) = stream.read(&mut part) {
                if sender.send(part[..count].to_vec()).is_err() {
                    break;
                }
            }
        });
        Terminal { keys: child.stdin.take().unwrap(), child, shown, seen: vec![] }
    }

    pub fn type_keys(&mut self, keys: &str) {
        self.keys.write_all(keys.as_bytes()).unwrap();
        self.keys.flush().unwrap();
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }

    /// Wait until it shows `text`.
    pub fn expect(&mut self, text: &str) {
        let deadline = Instant::now() + WAIT; // (it may go on drawing without ever showing it)
        while !self.text().contains(text) {
            let more = self.shown.recv_timeout(deadline.saturating_duration_since(Instant::now()));
            self.seen.extend(more.unwrap_or_else(|_| panic!("no {text:?} in {}", self.text())));
        }
    }

    /// Wait until the program ends; everything it showed.
    pub fn finish(mut self) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            match self.shown.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(more) => self.seen.extend(more),
                Err(RecvTimeoutError::Disconnected) => return self.text(),
                Err(RecvTimeoutError::Timeout) => panic!("it goes on: {}", self.text()),
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `chatty` with a stand-in `tor` program, whose onion address is `name`'s.
#[cfg(unix)]
pub fn chatty_on_tor(home: &Path, name: &str, tor: &fake_tor::FakeTor, args: &[&str]) -> Command {
    let mut command = chatty(home);
    command
        .args(args)
        .env("CHATTY_TOR", stand_in_tor())
        .env("CHATTY_TEST_ONION", fake_tor::onion(name))
        .env("CHATTY_TEST_TOR", tor.folder.lock().unwrap().as_ref().unwrap())
        .env("CHATTY_TEST_SOCKS", tor.socks());
    command
}
