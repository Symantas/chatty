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
    let test = if test.contains("::") { test.to_owned() } else { format!("integrity::linux::tests::{test}") };
    command.args(["--exact", &test, "--nocapture", "--test-threads=1"]);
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
    let mut helper = Helper::start(&mut Command::new("cat"));
    // (until it answers, Linux may still show the program that started it)
    helper.0.stdin.as_mut().unwrap().write_all(b"ready\n").unwrap();
    assert!(helper.ready());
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

#[test]
fn pages_that_are_no_longer_the_files_are_seen() {
    let code = &parse_maps("1000-3000 r-xp 00001000 08:01 7 /usr/local/bin/chatty")[0];
    let part = |range: &str, inode: u32, fields: &str| format!("{range} r-xp 00001000 08:01 {inode} /usr/local/bin/chatty\n{fields}");
    let clean = "Rss: 8 kB\nAnonymous:             0 kB\nSwap: 4 kB\nSwapPss:               0 kB\nVmFlags: rd ex mr\n";
    let judged = |smaps: String| untouched(&smaps, code);
    let other = part("5000-6000", 9, "Anonymous: 4 kB\nSwapPss: 0 kB\n");
    assert_eq!(judged(part("1000-3000", 7, clean) + &other), Some(true));
    assert_eq!(judged(part("1000-2000", 7, clean) + &part("2000-3000", 7, clean)), Some(true));
    assert_eq!(judged(part("1000-2000", 7, clean) + &part("2000-3000", 7, "Anonymous: 4 kB\nSwapPss: 0 kB\n")), Some(false));
    assert_eq!(judged(part("1000-3000", 7, "Anonymous: 0 kB\nSwapPss: 4 kB\n")), Some(false));
    assert_eq!(judged(part("1000-3000", 8, clean)), Some(false), "another file's");
    // What isn't said is not taken for a yes.
    assert_eq!(judged(part("1000-2000", 7, clean)), None);
    assert_eq!(judged(part("1000-3000", 7, "Anonymous: 0 kB\n")), None);
    assert_eq!(judged(part("1000-3000", 7, "SwapPss: 0 kB\n")), None);
    assert_eq!(judged(String::new()), None);
}

#[test]
fn own_memory_is_read_without_a_file() {
    let secret = [7u8; 5000];
    let mut copy = [0u8; 5000];
    read_own(secret.as_ptr() as u64, &mut copy).unwrap();
    assert_eq!(copy, secret);
    assert!(read_own(0, &mut copy).is_err(), "nothing is there");
}

/// The one who starts Chatty can answer its system calls in the kernel's place: "done", though nothing was copied.
#[test]
#[allow(unsafe_code)]
fn a_made_up_answer_is_not_taken_for_a_copy() {
    let (listener, supervisor) = std::sync::mpsc::channel();
    let asking = std::thread::spawn(move || {
        let step = |code: u32, jt, jf, k| libc::sock_filter { code: code as u16, jt, jf, k };
        let mut filter = [
            step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0), // the number of the call
            step(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 1, libc::SYS_process_vm_readv as u32),
            step(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_USER_NOTIF),
            step(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
        ];
        let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_mut_ptr() };
        // SAFETY: both calls change only this thread, which ends with the test; `program` is valid while they run.
        let fd = unsafe {
            assert_eq!(
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong),
                0
            );
            libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, libc::SECCOMP_FILTER_FLAG_NEW_LISTENER, &program)
        };
        listener.send(fd as libc::c_int).unwrap();
        (fd >= 0).then(|| read_own([7u8; 64].as_ptr() as u64, &mut [0u8; 64]))
    });
    let fd = supervisor.recv().unwrap();
    if fd >= 0 {
        // SAFETY: plain structs of numbers, for which zeros are valid; the kernel fills in and reads what the calls name.
        unsafe {
            let mut asked: libc::seccomp_notif = std::mem::zeroed();
            assert_eq!(libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_RECV as _, &mut asked), 0);
            let mut answer: libc::seccomp_notif_resp = std::mem::zeroed();
            (answer.id, answer.val) = (asked.id, 64 + 16);
            assert_eq!(libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_SEND as _, &mut answer), 0);
            libc::close(fd);
        }
    }
    match asking.join().unwrap() {
        Some(read) => assert!(read.is_err(), "a made-up answer was believed"),
        None => eprintln!("skipped: no seccomp listener here"),
    }
}

/// A command that runs `program` as root; None where that is not possible without a password.
pub fn as_root(program: &std::path::Path) -> Option<Command> {
    if crate::hardening::euid() == 0 {
        return Some(Command::new(program));
    }
    let sudo = Command::new("sudo").args(["-n", "true"]).output().is_ok_and(|output| output.status.success());
    assert!(sudo || std::env::var_os("CI").is_none(), "CI has a sudo that asks for no password");
    sudo.then(|| {
        let mut command = Command::new("sudo");
        command.arg("-n").arg(program); // (it hands on no variables)
        command
    })
}

/// This test program as Chatty is installed: root's, and closed to everyone else, which that program does itself.
pub struct Installed(pub std::path::PathBuf);

impl Installed {
    /// None where this can't be had.
    pub fn new() -> Option<Self> {
        let own = std::env::current_exe().unwrap();
        // Everything in it is root's, so that only root can change it: made by root's own tools.
        let script = "set -e; umask 022; d=$(mktemp -d); chmod 755 $d; cp \"$1\" $d/chatty; cp \"$1\" $d/copy; chmod 755 $d/*; echo $d";
        let made = as_root("sh".as_ref())?.args(["-c", script, "sh"]).arg(&own).output().unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let installed = Installed(String::from_utf8(made.stdout).unwrap().trim().into());
        let close = this_program("this_program_closes_itself_as_root_when_asked");
        let mut closes = as_root("env".as_ref())?;
        closes.arg(format!("{ROLE}=install")).arg(installed.0.join("chatty")).args(close.get_args()).current_dir("/");
        let output = closes.output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        crate::lockdown::sums::check(&installed.0.join("chatty")).expect("it closed itself");
        Some(installed)
    }

    /// Run only `test` of it (of this file, or with its path), as an ordinary user.
    pub fn command(&self, test: &str) -> Command {
        let mut command = Command::new(self.0.join("chatty"));
        command.args(this_program(test).get_args()).current_dir("/");
        if crate::hardening::euid() == 0 {
            use std::os::unix::process::CommandExt;
            command.uid(65534).gid(65534);
            // root can read any file
        }
        command
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        let _ = as_root("rm".as_ref()).map(|mut rm| rm.arg("-r").arg(&self.0).status());
    }
}

#[test]
fn this_program_closes_itself_as_root_when_asked() {
    if std::env::var(ROLE).is_ok_and(|role| role == "install") {
        crate::lockdown::close(&std::env::current_exe().unwrap()).unwrap();
    }
}

/// Chatty as it is installed: root's, and closed to everyone else. It was taken for unchanged without a look.
#[test]
fn a_program_that_only_root_can_read_is_compared_with_what_root_wrote_down() {
    use crate::lockdown::sums;
    const NAME: &str = "a_program_that_only_root_can_read_is_compared_with_what_root_wrote_down";
    let own = std::env::current_exe().unwrap();
    match std::env::var(ROLE).as_deref() {
        // The installed program, as its user.
        Ok(copy) => {
            sums::look_at_birth();
            assert!(sums::born_closed());
            assert_eq!(std::fs::read(&own).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
            can_compare().unwrap();
            let original = std::fs::read(copy).unwrap();
            assert!(crate::lockdown::holds(&own, &original) && !crate::lockdown::holds(&own, &original[1..]));
            let mut code = parse_maps(&std::fs::read_to_string("/proc/self/maps").unwrap());
            code.retain(|m| executable(m) && std::path::Path::new(&m.path) == own);
            assert!(!code.is_empty());
            for m in &mut code {
                assert!(matches_file(m).unwrap());
                // The same code elsewhere in memory: right by what root wrote down, but not the file's own pages.
                let (length, expected) = Sums::of(&own).unwrap().code(m.offset, m.end - m.start).unwrap();
                let mut copy = original[m.offset as usize..(m.offset + length) as usize].to_vec();
                copy.resize((m.end - m.start) as usize, 0);
                let at = copy.as_ptr() as u64;
                assert_eq!(sha256(at, at + length).unwrap(), expected);
                (m.start, m.end) = (at, at + (m.end - m.start));
                assert!(!matches_file(m).unwrap());
                copy[length as usize - 1] ^= 1;
                assert_ne!(sha256(at, at + length).unwrap(), expected, "one byte of its code is another");
                assert!(!matches_file(m).unwrap());
                m.path += ".gone";
                assert!(matches_file(m).is_err(), "nothing to compare it with");
            }
        }
        Err(_) => {
            let Some(installed) = Installed::new() else { return println!("skipped: it needs root") };
            let output = installed.command(NAME).env(ROLE, installed.0.join("copy")).output().unwrap();
            let said = String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success() && said.contains("1 passed"), "{said}");
        }
    }
}

#[test]
fn a_part_of_the_system_that_another_program_made_is_named() {
    if is_helper() {
        assert_eq!(namespace_risk().is_some(), std::env::var(ROLE).unwrap() == "apart");
        // Whoever started it can have the question refused: then it can't tell, and says so.
        refuse_openat2();
        assert!(namespace_risk().is_some());
        return;
    }
    const NAME: &str = "a_part_of_the_system_that_another_program_made_is_named";
    assert!(judge_namespace(FIRST_USERS).is_none() && judge_namespace(4_026_532_000).is_some());
    let first = namespace_risk().is_none();
    assert!(!first || this_program(NAME).status().unwrap().success());
    if !Command::new("unshare").args(["-Urm", "true"]).status().is_ok_and(|status| status.success()) {
        return eprintln!("skipped: this system does not let everyone make namespaces");
    }
    // The program that made it may also put the file of the system's first one in the place where Chatty looks.
    let covered = "mount -t tmpfs none /proc/$$/ns; : > /proc/$$/ns/user; mount --bind /proc/self/fd/9 /proc/$$/ns/user;";
    let own = this_program(NAME);
    for cover in ["", covered] {
        let mut apart = Command::new("sh");
        let script = format!("exec 9</proc/self/ns/user; exec unshare -Urm sh -ec '{cover} exec \"$@\"' sh \"$@\"");
        apart.args(["-ec", &script, "sh"]).arg(own.get_program()).args(own.get_args()).env(ROLE, "apart");
        assert!(apart.status().unwrap().success(), "{cover}");
    }
}

/// Another process' files in the place of Chatty's own are in /proc too.
#[test]
fn what_is_put_over_chattys_files_in_proc_is_not_read() {
    if is_helper() {
        for file in ["/proc/self/status", "/proc/self/maps"] {
            assert_eq!(proc::read(file).unwrap_err().kind(), io::ErrorKind::InvalidData, "{file}");
        }
        assert!(proc::list("/proc/self/task").unwrap().contains(&std::process::id().to_string()));
        assert!(!unseen().is_empty());
        assert!(crate::hardening::tracer().is_err());
        return;
    }
    if !Command::new("unshare").args(["-Urm", "true"]).status().is_ok_and(|status| status.success()) {
        return eprintln!("skipped: this system does not let everyone make namespaces");
    }
    let own = this_program("what_is_put_over_chattys_files_in_proc_is_not_read");
    let script = "sleep 60 & for file in status maps; do mount --bind /proc/$!/$file /proc/$$/$file; done; exec \"$@\"";
    let mut apart = Command::new("unshare");
    apart.args(["-Urm", "sh", "-ec", script, "sh"]).arg(own.get_program()).args(own.get_args()).env(ROLE, "covered");
    assert!(apart.status().unwrap().success());
}

/// Have Linux answer openat2 in this thread as one that doesn't know it.
#[allow(unsafe_code)]
fn refuse_openat2() {
    let step = |code: u32, jt, jf, k| libc::sock_filter { code: code as u16, jt, jf, k };
    let mut filter = [
        step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0), // the number of the call
        step(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 1, libc::SYS_openat2 as u32),
        step(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
        step(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_mut_ptr() };
    // SAFETY: both calls change only this thread, of a process that ends with the test; `program` is valid while they run.
    unsafe {
        let zero = 0 as libc::c_ulong;
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, zero, zero, zero), 0);
        assert_eq!(libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER as libc::c_ulong, &program), 0);
    }
}

/// Each look hashes all of the code: a change of any byte shows, wherever it is in the parts that are read.
#[test]
fn a_change_of_any_byte_changes_the_hash() {
    let mut code = vec![7u8; 2 * PART + 5000];
    let hash_now = |code: &[u8]| {
        let start = code.as_ptr() as u64;
        (hash(start, start + code.len() as u64).unwrap(), sha256(start, start + code.len() as u64).unwrap())
    };
    let before = hash_now(&code);
    assert_eq!(before.1, <[u8; 32]>::from(Sha256::digest(&code)));
    for at in [0, 1, PART - 1, PART, 2 * PART - 1, 2 * PART, code.len() - 1] {
        code[at] ^= 1;
        let now = hash_now(&code);
        assert!(now.0 != before.0 && now.1 != before.1, "byte {at}");
        code[at] ^= 1;
    }
    assert_eq!(hash_now(&code), before);
}
