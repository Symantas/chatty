// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What counts as a spy tool, and what only looks like one. The tests of the
//! watchdog as a whole are in integrity/tests.rs.

use super::*;
use crate::integrity::tools::{judge, tool_cut_short};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Stdio};

const ROLE: &str = "CHATTY_LINUX_TEST";

/// A helper process, ended when the test is.
struct Helper(Child, BufReader<ChildStdout>);

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Helper {
    fn start(command: &mut Command) -> Self {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Helper(child, out)
    }

    /// Wait until it says it is ready. False if it ended instead.
    fn ready(&mut self) -> bool {
        let mut line = String::new();
        // The test runner may have begun a line ("test … ... ") before ours.
        while !line.trim_end().ends_with("ready") {
            line.clear();
            if self.1.read_line(&mut line).unwrap() == 0 {
                return false;
            }
        }
        true
    }
}

/// This test program, running only `test`, which sees `ROLE` set.
fn this_program(test: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", &format!("integrity::linux::tests::{test}"), "--nocapture", "--test-threads=1"]);
    command.env(ROLE, "1");
    command
}

fn is_helper() -> bool {
    std::env::var_os(ROLE).is_some()
}

/// Say that this helper is ready, and wait for a line.
fn ready_and_wait() {
    println!("ready");
    std::io::stdin().read_line(&mut String::new()).unwrap();
}

/// A shell in a namespace of its own, where it may mount what it likes.
/// None where this system doesn't allow that to everyone.
fn in_a_namespace(script: &str) -> Option<Helper> {
    let mut helper = Helper::start(Command::new("unshare").args(["-rm", "sh", "-ec", script]));
    if helper.ready() {
        return Some(helper);
    }
    assert!(std::env::var_os("CHATTY_TEST_NAMESPACES").is_none(), "no namespaces, though this computer is set up to allow them");
    eprintln!("skipped: this system does not let everyone make namespaces");
    None
}

fn process(pid: u32, name: &str, program: Option<&str>) -> Process {
    Process { pid, name: name.into(), program: program.map(Into::into) }
}

#[test]
fn a_name_alone_is_no_proof_of_a_tool() {
    // Any program can call itself so.
    assert!(matches!(judge(&process(1, "gdb", None), &[]), Some(Finding::ToolName(_))));
    assert!(matches!(judge(&process(1, "gdb", Some("/usr/bin/python3")), &[]), Some(Finding::ToolName(_))));
    // Any program can be copied to such a file.
    assert!(matches!(judge(&process(1, "x", Some("/tmp/gdb")), &[]), Some(Finding::ToolName(_))));
    assert_eq!(judge(&process(1, "cat", Some("/usr/bin/cat")), &[]), None);
    // A tool that you listed counts by its file, not by the name alone.
    let extra = ["mytool".to_owned()];
    assert!(matches!(judge(&process(1, "x", Some("/tmp/mytool")), &extra), Some(Finding::Interference(_))));
    assert!(matches!(judge(&process(1, "mytool", None), &extra), Some(Finding::ToolName(_))));
}

#[test]
fn a_name_that_linux_cut_short_is_recognised() {
    assert_eq!(tool_cut_short("cheatengine-x86").as_deref(), Some("Cheat Engine"));
    assert_eq!(tool_cut_short("cheatengine-x8"), None);
    assert_eq!(tool_cut_short("gdb"), None);
}

#[test]
fn only_the_installed_program_itself_is_proof() {
    let helper = Helper::start(&mut Command::new("cat")); // waits for its input
    let pid = helper.0.id();
    let program = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    let program = program.to_str().unwrap();
    assert!(runs_installed(pid, program), "{program}");
    // The path of another program, one that is not there, and one that anyone could have put there.
    assert!(!runs_installed(pid, std::fs::canonicalize("/bin/sh").unwrap().to_str().unwrap()));
    assert!(!runs_installed(pid, "/usr/bin/there-is-no-such-tool"));
    assert!(!runs_installed(std::process::id(), std::env::current_exe().unwrap().to_str().unwrap()));
}

#[test]
fn another_program_shown_at_an_installed_path_is_no_proof() {
    let cat = std::fs::canonicalize("/bin/cat").unwrap();
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let (cat, shell) = (cat.to_str().unwrap(), shell.to_str().unwrap());
    // The shell, at the path of cat. (Not the other way round: cat may be one
    // program with many others, which goes by the name it is started with.)
    let Some(helper) = in_a_namespace(&format!("mount --bind {shell} {cat}; echo ready; exec {cat}")) else { return };
    let link = format!("/proc/{}/exe", helper.0.id());
    // "ready" comes a moment before it runs what it is to run.
    let shown = (0..100).find_map(|_| {
        std::thread::sleep(Duration::from_millis(20));
        let exe = std::fs::read_link(&link).ok()?;
        (exe.to_str() == Some(cat)).then_some(exe)
    });
    assert!(shown.is_some(), "it did not start, or the link does not lie, and then this tests nothing");
    assert_eq!(file_id(&link), file_id(shell));
    assert!(!runs_installed(helper.0.id(), cat));
}

#[test]
fn an_ordinary_file_at_the_path_of_chattys_memory_raises_no_alarm() {
    // In a process of its own: other tests open the memory of this one.
    if !is_helper() {
        assert!(this_program("an_ordinary_file_at_the_path_of_chattys_memory_raises_no_alarm").status().unwrap().success());
        return;
    }
    let memory = format!("/proc/{}/mem", std::process::id());
    let script = format!("mount --bind /etc/passwd {memory}; exec 3<{memory}; echo ready; read line");
    let Some(helper) = in_a_namespace(&script) else { return };
    let shown = std::fs::read_link(format!("/proc/{}/fd/3", helper.0.id())).unwrap();
    assert_eq!(shown.to_str(), Some(&*memory), "the link does not lie, so this tests nothing");
    assert_eq!(memory_holders(), Vec::<String>::new());
}

/// Every way to open Chatty's memory in /proc counts, also through a thread.
#[test]
fn open_memory_is_found_whatever_its_path() {
    if is_helper() {
        let (say, hear) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            say.send(std::fs::read_link("/proc/thread-self").unwrap()).unwrap();
            std::thread::sleep(Duration::from_secs(60));
        });
        let thread = hear.recv().unwrap();
        assert_eq!(memory_holders(), Vec::<String>::new());
        println!("thread {}", thread.file_name().unwrap().to_str().unwrap());
        for _ in 0..3 {
            ready_and_wait(); // now the parent has our memory open
            println!("found {}", memory_holders().len());
        }
        return;
    }
    let mut helper = Helper::start(&mut this_program("open_memory_is_found_whatever_its_path"));
    let mut after = |word: &str| loop {
        let mut line = String::new();
        assert!(helper.1.read_line(&mut line).unwrap() > 0, "the helper ended");
        if let Some((_, rest)) = line.split_once(word) {
            return rest.trim().to_owned();
        }
    };
    let (pid, thread) = (helper.0.id(), after("thread "));
    for path in [format!("/proc/{pid}/mem"), format!("/proc/{pid}/task/{thread}/mem"), format!("/proc/{thread}/mem")] {
        // A parent may open its child's memory (even under Yama's ptrace_scope=1).
        let _memory = std::fs::File::open(&path).unwrap();
        helper.0.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
        // (For a moment, a child that another test starts has it open as well.)
        assert_ne!(after("found "), "0", "{path}");
    }
}

/// What `process_vm_readv` gets from `address` in process `pid`.
#[allow(unsafe_code)]
fn read_without_a_file(pid: u32, address: usize) -> std::io::Result<[u8; 8]> {
    let mut buffer = [0u8; 8];
    let here = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: 8 };
    let there = libc::iovec { iov_base: address as *mut libc::c_void, iov_len: 8 };
    // SAFETY: writes at most 8 bytes, to `buffer`, which has room for them. The other address is only read, by the kernel.
    match unsafe { libc::process_vm_readv(pid as libc::pid_t, &here, 1, &there, 1, 0) } {
        8 => Ok(buffer),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Such a read leaves no open file to find, so it has to be refused.
#[test]
fn memory_cannot_be_read_without_a_file_once_chatty_is_closed() {
    const NAME: &str = "memory_cannot_be_read_without_a_file_once_chatty_is_closed";
    match std::env::var(ROLE).as_deref() {
        // Chatty: something to read, before it closes itself and after.
        Ok("read") => {
            let secret = Box::new(*b"a secret");
            println!("address {}", std::ptr::from_ref(&*secret) as usize);
            ready_and_wait();
            crate::hardening::harden_process();
            ready_and_wait();
            std::hint::black_box(&secret);
        }
        // Another program of the same user, and its parent, so that Yama allows it.
        Ok(_) => {
            let mut chatty = Helper::start(this_program(NAME).env(ROLE, "read"));
            let mut line = String::new();
            while !line.contains("address ") {
                line.clear();
                assert!(chatty.1.read_line(&mut line).unwrap() > 0, "the helper ended");
            }
            let address: usize = line.split_once("address ").unwrap().1.trim().parse().unwrap();
            assert!(chatty.ready());
            let pid = chatty.0.id();
            assert_eq!(&read_without_a_file(pid, address).expect("open to its parent until then"), b"a secret");
            chatty.0.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
            assert!(chatty.ready());
            assert_eq!(read_without_a_file(pid, address).unwrap_err().raw_os_error(), Some(libc::EPERM));
        }
        // Not as root, who may read everything.
        Err(_) => {
            use std::os::unix::process::CommandExt;
            let mut command = this_program(NAME);
            let mut copy = None;
            if crate::hardening::euid() == 0 {
                // It may not be able to reach this program where it is.
                let dir = tempfile::Builder::new().permissions(std::os::unix::fs::PermissionsExt::from_mode(0o755)).tempdir().unwrap();
                let program = dir.path().join("chatty-test");
                // Copied by another program: open for writing in this one, no other test's child could be started from it.
                assert!(Command::new("cp").arg(std::env::current_exe().unwrap()).arg(&program).status().unwrap().success());
                let arguments: Vec<_> = command.get_args().map(ToOwned::to_owned).collect();
                command = Command::new(&program);
                command.args(arguments).env(ROLE, "1").current_dir("/").uid(65534).gid(65534);
                copy = Some(dir);
            }
            let status = command.stdout(Stdio::null()).status().unwrap();
            drop(copy);
            assert!(status.success());
        }
    }
}

#[test]
fn proc_files_are_read() {
    assert_eq!(inode_in("pos:\t0\nflags:\t02100000\nmnt_id:\t22\nino:\t12321\n"), Some(12321));
    assert_eq!(inode_in("pos:\t0\nflags:\t02100000\nmnt_id:\t22\n"), None);
    assert!(of_the_kernel("2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0"));
    assert!(!of_the_kernel("700 (a) S 0 0 0 0 -1 2129984) S 1 700 700 0 -1 4194304 0 0"));
    assert!(!of_the_kernel(""));
    assert!(!of_the_kernel(&std::fs::read_to_string("/proc/self/stat").unwrap()));
}

/// As an ordinary user, the programs of others are closed, and that is said.
#[test]
fn what_could_not_be_looked_into_is_counted() {
    let mut closed_to_us = Helper::start(&mut this_program("stand_in_that_is_closed"));
    assert!(closed_to_us.ready());
    let said = not_inspected();
    if crate::hardening::euid() == 0 {
        return; // root may look into every program
    }
    let said = said.expect("at least the helper is closed");
    assert!(said.contains("program"), "{said}");
}

/// For `what_could_not_be_looked_into_is_counted`.
#[test]
fn stand_in_that_is_closed() {
    if is_helper() {
        crate::hardening::harden_process();
        ready_and_wait();
    }
}
