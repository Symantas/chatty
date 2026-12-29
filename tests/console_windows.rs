// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Chatty started as the menu starts it, by a program without a console: its own window comes without one, also in the
//! processes that it makes, and what speaks in a terminal gets one.
#![cfg(windows)]
#![allow(unsafe_code)]

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{AttachConsole, FreeConsole};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

const WITHOUT: &str = "CHATTY_TEST_WITHOUT_CONSOLE";
const DETACHED_PROCESS: u32 = 8;

/// The program, ended with the test.
struct Chatty(Child);

impl Drop for Chatty {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(home: &Path, args: &[&str]) -> Chatty {
    let mut command = Command::new(env!("CARGO_BIN_EXE_chatty"));
    command.args(args).arg("--home").arg(home).env("CHATTY_NO_KEYRING", "1").env_remove("CHATTY_HOME");
    // (it waits for a line that never comes, where it asks in a terminal)
    Chatty(command.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap())
}

/// A process that `parent` made.
fn child_of(parent: u32) -> Option<u32> {
    made_by(&[parent]).first().copied()
}

/// All processes that one of `parents` made.
fn made_by(parents: &[u32]) -> Vec<u32> {
    // SAFETY: a snapshot that is closed here, and an entry of ours with its size.
    unsafe {
        let all = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        assert_ne!(all, INVALID_HANDLE_VALUE);
        let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let (mut more, mut found) = (Process32FirstW(all, &mut entry), Vec::new());
        while more != 0 {
            let name = String::from_utf16_lossy(&entry.szExeFile);
            if parents.contains(&entry.th32ParentProcessID) && name.starts_with("chatty") {
                found.push(entry.th32ProcessID);
            }
            more = Process32NextW(all, &mut entry);
        }
        CloseHandle(all);
        found
    }
}

/// Whether the process has a console, asked by one that has none.
fn has_console(process: u32) -> bool {
    // SAFETY: plain numbers.
    unsafe { AttachConsole(process) != 0 && FreeConsole() != 0 }
}

/// Whether the starter and the launcher that it made have a console. (Once the launcher has made a process too, that is
/// settled: one that was only just made has none yet.)
fn consoles(chatty: &mut Chatty) -> [bool; 2] {
    let (starter, deadline) = (chatty.0.id(), Instant::now() + Duration::from_secs(30));
    loop {
        if let Some(launcher) = child_of(starter).filter(|&launcher| child_of(launcher).is_some()) {
            return [has_console(starter), has_console(launcher)];
        }
        assert!(chatty.0.try_wait().unwrap().is_none() && Instant::now() < deadline, "it made no process");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// However early Chatty is ended by force: a process that was only just made, and never ran, must not stay behind.
#[test]
fn nothing_is_left_of_a_chatty_that_is_ended_as_it_starts() {
    let dir = tempfile::tempdir().unwrap();
    for round in 0..12 {
        let chatty = start(&dir.path().join(round.to_string()), &[]);
        let deadline = Instant::now() + Duration::from_secs(30);
        let launcher = loop {
            if let Some(launcher) = child_of(chatty.0.id()).filter(|&launcher| child_of(launcher).is_some()) {
                break launcher;
            }
            assert!(Instant::now() < deadline, "it made no process");
        };
        std::thread::sleep(Duration::from_millis(round * 7));
        let mut all = made_by(&[launcher]);
        all.push(launcher);
        drop(chatty);
        while !made_by(&all).is_empty() || child_of(launcher).is_some() {
            assert!(Instant::now() < deadline, "left behind in round {round}: {:?}", made_by(&all));
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[test]
fn only_a_chatty_that_speaks_in_a_terminal_has_a_console() {
    if std::env::var_os(WITHOUT).is_none() {
        let name = "only_a_chatty_that_speaks_in_a_terminal_has_a_console";
        let mut again = Command::new(std::env::current_exe().unwrap());
        again.args(["--exact", name, "--nocapture"]).env(WITHOUT, "1").creation_flags(DETACHED_PROCESS);
        let output = again.output().unwrap();
        assert!(output.status.success(), "{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(consoles(&mut start(&dir.path().join("window"), &[])), [false; 2], "its own window");
    assert_eq!(consoles(&mut start(&dir.path().join("terminal"), &["--terminal"])), [true; 2], "in a terminal");
}
