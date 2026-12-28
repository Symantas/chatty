// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Attacks on a running Chatty by another program of the same user, on Linux, and by an
//! administrator on a locked one. `common/attack.rs` says how those that still work are marked.
//!
//! They attack only a Chatty that the test started, in a home of its own. What they look for is
//! made up at random for each run, and all they tell is whether it was found: never what else is in memory.
//!
//! Another program may open Chatty's memory only where Yama's `ptrace_scope` is 0 or missing. Started as root,
//! who may read everything, those tests run themselves again as an ordinary user.
#![cfg(target_os = "linux")]

#[path = "common/attack.rs"]
mod attack;
mod common;
#[path = "common/fake_tor.rs"]
mod fake_tor;
#[path = "common/program.rs"]
mod program;

use std::fs::File;
use std::io::{BufRead, ErrorKind, Read, Seek};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use attack::{closed, open_until, Outcome};
use program::*;

/// Set for this test program when it runs again as the attacker (`helper`), or as an ordinary user (`as_user`).
const ROLE: &str = "CHATTY_ATTACK_ROLE";
/// How often an attack on the moment Chatty starts is tried.
const STARTS: usize = 20;

// --- who runs what ---------------------------------------------------------------------

fn is_root() -> bool {
    chatty::hardening::euid() == 0
}

/// A folder of root's with the programs, and in it Chatty as the installer leaves it: root's, and closed by itself
/// to everyone else (`chatty guard lock` has the same command run in `/usr/local/bin`).
struct Installed(PathBuf);

impl Installed {
    fn new() -> Installed {
        let script = "set -e; umask 022; dir=$(mktemp -d /tmp/chatty-attacks.XXXXXX); chmod 755 $dir
            cp \"$1\" $dir/attacks; cp \"$2\" $dir/chatty; cp \"$3\" $dir/fake-tor.sh; chmod 755 $dir/*
            $dir/chatty --as-administrator lock; echo $dir";
        let mut command = as_root("sh");
        command.args(["-c", script, "sh"]).arg(std::env::current_exe().unwrap()).args([program(), stand_in_tor()]);
        let output = command.output().unwrap();
        assert!(output.status.success(), "{}", text(&output));
        let dir = Installed(String::from_utf8(output.stdout).unwrap().trim().into());
        assert_eq!(std::fs::metadata(dir.0.join("chatty")).unwrap().permissions().mode() & 0o7777, 0o711);
        dir
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        let _ = as_root("rm").arg("-r").arg(&self.0).status();
    }
}

/// `program`, run as root.
fn as_root(program: &str) -> Command {
    let mut command = Command::new(if is_root() { program } else { "sudo" });
    if !is_root() {
        command.args(["-n", program]);
    }
    command
}

/// Run the test `name` as an ordinary user, in this program started again, against an installed Chatty.
fn as_user(name: &str, test: impl FnOnce()) {
    if std::env::var(ROLE).is_ok_and(|role| role == "user") {
        return test();
    }
    if !as_root("true").output().is_ok_and(|output| output.status.success()) {
        return closed(Outcome::CannotRun("it takes root, or sudo without a password, to install Chatty".into()));
    }
    // The tests share one.
    static COPY: Mutex<Weak<Installed>> = Mutex::new(Weak::new());
    let copy = {
        let mut shared = COPY.lock().unwrap_or_else(|e| e.into_inner());
        shared.upgrade().unwrap_or_else(|| {
            let installed = Arc::new(Installed::new());
            *shared = Arc::downgrade(&installed);
            installed
        })
    };
    let mut command = Command::new(copy.0.join("attacks"));
    command
        .args([name, "--exact", "--nocapture"])
        .env(ROLE, "user")
        .env("CHATTY_TEST_PROGRAM", copy.0.join("chatty"))
        .env("CHATTY_TEST_TOR_PROGRAM", copy.0.join("fake-tor.sh"))
        .env("HOME", "/nonexistent")
        .env_remove("TMPDIR")
        .current_dir("/");
    if is_root() {
        command.uid(65534).gid(65534);
    }
    let output = command.output().unwrap();
    println!("as an ordinary user:\n{}", text(&output));
    assert!(output.status.success() && text(&output).contains("1 passed"), "it failed as an ordinary user");
}

/// Why no program may open the memory of another here, if that is so.
fn yama() -> Option<Outcome> {
    let scope = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").ok()?;
    (scope.trim() != "0").then(|| Outcome::CannotRun(format!("Yama's ptrace_scope is {}, not 0", scope.trim())))
}

/// Send a signal to a process that this test started, or one started by it.
#[allow(unsafe_code)]
fn signal(pid: u32, signal: libc::c_int) {
    // SAFETY: only sends a signal; it changes nothing here.
    unsafe { libc::kill(libc::pid_t::try_from(pid).unwrap(), signal) };
}

/// When a process started: with its number, that is it and no later one. None if it is gone.
fn started(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?.1.split_ascii_whitespace().nth(19).map(str::to_owned)
}

/// A process, and all that it and those started.
fn family(pid: u32) -> Vec<u32> {
    let mut family = vec![pid];
    let mut looked_at = 0;
    while let Some(pid) = family.get(looked_at) {
        for thread in std::fs::read_dir(format!("/proc/{pid}/task")).into_iter().flatten().flatten() {
            let children = std::fs::read_to_string(thread.path().join("children")).unwrap_or_default();
            family.extend(children.split_ascii_whitespace().map(|child| child.parse::<u32>().unwrap()));
        }
        looked_at += 1;
    }
    family
}

/// End a process that this test started at that time, and its family: the stand-in Tor would outlive its Chatty.
fn kill(pid: u32, start: &Option<String>) {
    if start.is_some() && started(pid) == *start {
        family(pid).into_iter().for_each(|pid| signal(pid, libc::SIGKILL));
    }
}

/// Text that is nowhere else: 20 random letters.
fn canary() -> String {
    let mut random = [0u8; 20];
    getrandom::fill(&mut random).unwrap();
    random.iter().map(|byte| char::from(b'a' + byte % 26)).collect()
}

/// Ask until `done` or the time is up; the last answer.
fn poll<T>(within: Duration, mut ask: impl FnMut() -> T, done: impl Fn(&T) -> bool) -> T {
    let deadline = Instant::now() + within;
    loop {
        let answer = ask();
        if done(&answer) || Instant::now() > deadline {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// --- two friends -----------------------------------------------------------------------

/// Bob in a chat, and Alice ready to start hers. (Dropped in this order.)
struct Lab {
    bob: Running,
    tor: fake_tor::FakeTor,
    _runtime: tokio::runtime::Runtime,
    dir: tempfile::TempDir,
}

impl Lab {
    fn new() -> Lab {
        let dir = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let tor = runtime.block_on(fake_tor::FakeTor::start());
        let network = dir.path().join("network");
        std::fs::create_dir(&network).unwrap();
        *tor.folder.lock().unwrap() = Some(network);
        let homes = [("alice", ALICE_PW), ("bob", BOB_PW)];
        let codes = homes.map(|(name, passphrase)| {
            set_up(&dir.path().join(name), name, passphrase);
            let mut on = Running::start(chatty_on_tor(&dir.path().join(name), name, &tor, &["direct", "on"]));
            on.type_line(passphrase);
            let code = on.expect("chatty3.");
            assert!(on.finish().success());
            code
        });
        for ((name, passphrase), code) in homes.iter().zip(codes.iter().rev()) {
            assert!(run(&dir.path().join(name), &["add", "--yes", code], &format!("{passphrase}\n")).status.success());
        }
        let mut bob = Running::start(chatty_on_tor(&dir.path().join("bob"), "bob", &tor, &["chat"]));
        bob.type_line(BOB_PW);
        bob.expect("chatting over Tor");
        Lab { bob, tor, _runtime: runtime, dir }
    }

    fn alice(&self) -> PathBuf {
        self.dir.path().join("alice")
    }

    /// What Alice's window needs to know, for a program that starts it.
    fn configure(&self, command: &mut Command) {
        for (name, value) in chatty_on_tor(&self.alice(), "alice", &self.tor, &[]).get_envs() {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        command.env("CHATTY_STILL", "1").env("TERM", "xterm-256color").env("SHELL", "/bin/sh");
        for name in ["CHATTY_ALLOW_DEBUGGING", "CHATTY_COVER", "CHATTY_LOCK_AFTER", "TMUX", "DISPLAY", "WAYLAND_DISPLAY"] {
            command.env_remove(name);
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        kill(self.bob.child.id(), &started(self.bob.child.id())); // (not waited for yet: the number is still its own)
    }
}

/// Alice's window at a terminal.
struct Window {
    terminal: Terminal,
    pid: u32,
    started: Option<String>,
}

impl Window {
    /// Alice's chat, in a shell that becomes Chatty once told to `go`: until then an attacker can prepare.
    /// `through` is a program that starts Chatty in the shell's place.
    fn ready(lab: &Lab, through: &str) -> Window {
        // In a shell of its own: `script` stops itself when its own child is stopped.
        let first = format!("stty cols 90 rows 24; sh -c 'echo pid=$$ ready; read go; exec {through} \"$@\"' sh ");
        let mut terminal = Terminal::start_with(&lab.alice(), "chat; exit $?", &first, |command| lab.configure(command));
        terminal.expect(" ready");
        let shown = terminal.text();
        let pid = shown.split_once("pid=").unwrap().1.split_once(' ').unwrap().0.parse().unwrap();
        Window { terminal, pid, started: started(pid) }
    }

    fn go(&mut self) {
        self.terminal.type_keys("go\n");
    }

    fn sign_in(&mut self, bob: &mut Running) {
        self.terminal.expect("Welcome back");
        self.terminal.seen.clear();
        self.unlock();
        bob.expect("alice is online");
    }

    fn unlock(&mut self) {
        self.terminal.type_keys(ALICE_PW);
        std::thread::sleep(Duration::from_millis(300)); // or Enter would be part of a paste
        self.terminal.type_keys("\r");
    }

    fn lock(&mut self) {
        self.terminal.seen.clear();
        std::thread::sleep(Duration::from_millis(300)); // or it would be part of a paste, too
        self.terminal.type_keys("\x0c"); // Ctrl-L
        self.terminal.expect("locked");
        self.terminal.seen.clear();
    }

    fn assert_running(&self) {
        assert!(is_chatty(self.pid), "Chatty still runs");
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        kill(self.pid, &self.started);
    }
}

// --- the attacker ----------------------------------------------------------------------

/// The attacker: a process of its own (`helper`) that opens one process' memory, keeps it open and searches it.
struct Attacker(Running);

impl Attacker {
    /// `sudo`: as root, asked for without a passphrase.
    fn start(sudo: bool, order: &str) -> Attacker {
        let this = std::env::current_exe().unwrap();
        let mut command = Command::new(if sudo { "sudo".as_ref() } else { this.as_os_str() });
        if sudo {
            command.args(["-n", "env", &format!("{ROLE}=helper")]).arg(&this);
        }
        command.args(["helper", "--exact", "--nocapture"]).env(ROLE, "helper");
        let mut attacker = Attacker(Running::start(command));
        attacker.0.type_line(order);
        attacker
    }

    fn answer(&mut self) -> String {
        let line = self.0.expect("> ");
        self.0.seen.clear();
        line.split_once("> ").unwrap().1.to_owned()
    }

    fn ask(&mut self, question: &str) -> usize {
        self.0.type_line(question);
        self.answer().parse().unwrap()
    }

    /// How often `text` is in the memory.
    fn count(&mut self, text: &str) -> usize {
        self.ask(&format!("text {text}"))
    }
}

impl Drop for Attacker {
    fn drop(&mut self) {
        self.0.stdin = None; // it ends then: started by sudo, it could not be killed
    }
}

/// Not a test: what an `Attacker` runs. Answers start with "> ".
///
/// First line: `start hidden|seen PID PROGRAM`, to open the memory of PID as soon as it has become PROGRAM,
/// or `now PID`. Says whether that is `in` or `shut`. Then questions.
#[test]
fn helper() {
    if std::env::var(ROLE).as_deref() != Ok("helper") {
        return;
    }
    let mut lines = std::io::stdin().lock().lines().map(Result::unwrap);
    let order = lines.next().unwrap();
    let words: Vec<&str> = order.splitn(4, ' ').collect();
    let memory = match words[..] {
        ["start", how, pid, program] => {
            if how == "hidden" {
                hide();
            }
            // While it is still a shell its memory opens, so a refusal later is Chatty's.
            Memory::open(pid).expect("another process of this user can be opened");
            match Memory::open_at_start(pid, program) {
                Some(memory) => memory,
                None => return println!("\n> shut"),
            }
        }
        ["now", pid] => {
            hide();
            match Memory::open_somehow(pid) {
                Ok(memory) => memory,
                Err(e) if e.kind() == ErrorKind::PermissionDenied => return println!("\n> shut"),
                Err(e) => panic!("neither opened nor refused: {e}"),
            }
        }
        _ => panic!("unknown order: {order}"),
    };
    println!("\n> in");
    for question in lines {
        let found = match question.split_once(' ').unwrap() {
            ("text", text) => memory.count(text),
            _ => panic!("unknown question"),
        };
        println!("\n> {found}");
    }
}

/// Out of sight of Chatty's watchdog: other programs of this user can't list what this one has open.
#[allow(unsafe_code)]
fn hide() {
    let none = 0 as libc::c_ulong;
    // SAFETY: PR_SET_DUMPABLE takes a number and changes only this process, a helper.
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, none, none, none, none) }, 0);
}

/// The memory of another process, open. What was opened stays so, whatever that process does later.
struct Memory {
    pid: u32,
    /// None where only `process_vm_readv` is allowed.
    bytes: Option<File>,
    maps: File,
}

impl Memory {
    fn open(pid: &str) -> std::io::Result<Memory> {
        let bytes = File::open(format!("/proc/{pid}/mem"))?;
        Ok(Memory { bytes: Some(bytes), ..Self::open_somehow(pid)? })
    }

    /// As `open`, but its `mem` file may stay shut.
    fn open_somehow(pid: &str) -> std::io::Result<Memory> {
        let maps = File::open(format!("/proc/{pid}/maps"))?;
        Ok(Memory { pid: pid.parse().unwrap(), bytes: File::open(format!("/proc/{pid}/mem")).ok(), maps })
    }

    /// Open it the moment `pid` runs `program`. None if it is shut from its first instruction.
    ///
    /// Any program of the same user may trace another. The kernel then halts it as it becomes another
    /// program, before the first instruction of that one: no luck is needed, however busy the computer is.
    #[allow(unsafe_code)]
    fn open_at_start(pid: &str, program: &str) -> Option<Memory> {
        let number: libc::pid_t = pid.parse().unwrap();
        let ask = |request, data: usize| {
            // SAFETY: none of these requests writes to memory of ours or of that process.
            let done = unsafe { libc::ptrace(request, number, std::ptr::null_mut::<libc::c_void>(), data as *mut libc::c_void) };
            assert_eq!(done, 0, "ptrace: {}", std::io::Error::last_os_error());
        };
        ask(libc::PTRACE_SEIZE, libc::PTRACE_O_TRACEEXEC as usize);
        println!("\n> armed");
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            let mut status = 0;
            // SAFETY: writes only to `status`.
            match unsafe { libc::waitpid(number, &mut status, libc::WNOHANG | libc::__WALL) } {
                0 => std::thread::sleep(Duration::from_millis(1)),
                waited if waited == number && libc::WIFSTOPPED(status) => {
                    let exec = status >> 8 == libc::SIGTRAP | libc::PTRACE_EVENT_EXEC << 8;
                    if let Some(result) = exec.then(|| Self::look(pid, program)).flatten() {
                        ask(libc::PTRACE_DETACH, 0);
                        return result;
                    }
                    ask(libc::PTRACE_CONT, if status >> 16 == 0 { libc::WSTOPSIG(status) as usize } else { 0 });
                }
                _ => panic!("the process ended: {status:#x}"),
            }
        }
        panic!("the process never became {program}");
    }

    /// None while `pid` is not `program` yet. Then its memory, or None if that is shut.
    fn look(pid: &str, program: &str) -> Option<Option<Memory>> {
        match std::fs::read_link(format!("/proc/{pid}/exe")) {
            Ok(running) if running != Path::new(program) => return None,
            Err(e) if e.kind() != ErrorKind::PermissionDenied => panic!("the process ended: {e}"),
            _ => {}
        }
        match Memory::open(pid) {
            Ok(memory) => {
                assert!(memory.map().contains(program), "it is Chatty's memory");
                Some(Some(memory))
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => Some(None),
            Err(e) => panic!("neither opened nor refused: {e}"),
        }
    }

    fn map(&self) -> String {
        let mut map = String::new();
        let mut file = &self.maps;
        file.rewind().unwrap();
        file.read_to_string(&mut map).unwrap();
        map
    }

    /// The contents of each region that `wanted` picks by its permissions and size.
    fn regions(&self, wanted: impl Fn(&str, usize) -> bool) -> Vec<Vec<u8>> {
        let map = self.map();
        let regions = map.lines().filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let (start, end) = fields.next()?.split_once('-')?;
            let (start, end) = (u64::from_str_radix(start, 16).ok()?, u64::from_str_radix(end, 16).ok()?);
            let size = usize::try_from(end - start).ok()?;
            if !wanted(fields.next()?, size) {
                return None;
            }
            let mut contents = vec![0; size];
            let mut done = 0;
            while done < size {
                let (rest, at) = (&mut contents[done..], start + done as u64);
                let read = match &self.bytes {
                    Some(bytes) => bytes.read_at(rest, at),
                    None => read_without_a_file(self.pid, at as usize, rest),
                };
                // Some pages can't be read (memfd_secret's, for one): those stay zeros here. What is behind them can.
                done += read.ok().filter(|&n| n > 0).unwrap_or(4096 - done % 4096);
            }
            Some(contents)
        });
        regions.collect()
    }

    /// How often `text` is in what Chatty can write to, or has closed for now (a small region): as UTF-8, a character at a time as an
    /// input line would keep it, or a cell for each as it is drawn.
    fn count(&self, text: &str) -> usize {
        let wide: Vec<u8> = text.chars().flat_map(|c| u32::from(c).to_le_bytes()).collect();
        let regions = self.regions(|access, size| access.starts_with("rw") || size <= 16 * 4096);
        assert!(regions.iter().map(Vec::len).sum::<usize>() > 100_000, "the memory could be read");
        regions.iter().map(|region| occurrences(region, text.as_bytes()) + occurrences(region, &wide) + drawn(region, text)).sum()
    }
}

/// `process_vm_readv`: from `address` in process `pid` to `buffer`; how much it got.
#[allow(unsafe_code)]
fn read_without_a_file(pid: u32, address: usize, buffer: &mut [u8]) -> std::io::Result<usize> {
    let here = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
    let there = libc::iovec { iov_base: address as *mut libc::c_void, iov_len: buffer.len() };
    // SAFETY: writes only to `buffer`, at most its length. The other address is only read, by the kernel.
    let read = unsafe { libc::process_vm_readv(pid as libc::pid_t, &here, 1, &there, 1, 0) };
    usize::try_from(read).map_err(|_| std::io::Error::last_os_error())
}

/// How often `text` stands in the cells of a window in `data`: each begins with its character, and they are aligned.
fn drawn(data: &[u8], text: &str) -> usize {
    let (cell, text) = (std::mem::size_of::<ratatui::buffer::Cell>(), text.as_bytes());
    let starts = (0..data.len().saturating_sub(cell * text.len())).step_by(8).filter(|at| data[*at] == text[0]);
    starts.filter(|at| text.iter().enumerate().all(|(i, c)| data[at + i * cell] == *c)).count()
}

/// How often `wanted` is in `data`. (The C library's search: Rust's own would be slow in a debug build.)
#[allow(unsafe_code)]
fn occurrences(mut data: &[u8], wanted: &[u8]) -> usize {
    let mut count = 0;
    loop {
        // SAFETY: both pointers are to that many readable bytes, and memmem only reads them.
        let found = unsafe { libc::memmem(data.as_ptr().cast(), data.len(), wanted.as_ptr().cast(), wanted.len()) };
        if found.is_null() {
            return count;
        }
        count += 1;
        data = &data[found as usize - data.as_ptr() as usize + wanted.len()..];
    }
}

/// Start Alice's window until an attacker opens its memory in the first moment; how many starts that took.
/// None if each of `STARTS` tries was refused.
fn open_during_start(lab: &Lab, how: &str) -> Option<(Window, Attacker, usize)> {
    let program = std::fs::canonicalize(program()).unwrap();
    (1..=STARTS).find_map(|start| {
        let mut window = Window::ready(lab, "");
        let mut attacker = Attacker::start(false, &format!("start {how} {} {}", window.pid, program.display()));
        assert_eq!(attacker.answer(), "armed");
        window.go();
        match attacker.answer().as_str() {
            "in" => Some((window, attacker, start)),
            "shut" => None,
            other => panic!("the attacker said {other}"),
        }
    })
}

// --- weakness 1: memory opened by another program ----------------------------------------

/// Whether that is a Chatty, and runs.
fn is_chatty(pid: u32) -> bool {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    status.starts_with("Name:\tchatty\n") && !status.contains("State:\tZ")
}

/// Chatty itself: the child of the process that was started, which only waits for it.
fn itself(starter: u32) -> u32 {
    let found = || family(starter).into_iter().skip(1).find(|pid| is_chatty(*pid));
    poll(WAIT, found, Option::is_some).expect("Chatty has a process of its own")
}

/// Another process of this user that is not this one's descendant, and doesn't close itself.
struct Stranger(u32, Option<String>);

impl Stranger {
    fn start() -> Stranger {
        // Its parent ends at once.
        let output = Command::new("sh").args(["-c", "sleep 600 >/dev/null 2>&1 & echo $!"]).stdin(Stdio::null()).output().unwrap();
        let pid = String::from_utf8(output.stdout).unwrap().trim().parse().unwrap();
        Stranger(pid, started(pid))
    }
}

impl Drop for Stranger {
    fn drop(&mut self) {
        kill(self.0, &self.1);
    }
}

#[test]
fn memory_is_closed_after_start() {
    as_user("memory_is_closed_after_start", || {
        if let Some(cannot) = yama() {
            return closed(cannot);
        }
        // The same reads work on a program that doesn't protect itself.
        let stranger = Stranger::start();
        let memory = Memory::open(&stranger.0.to_string()).unwrap();
        let start = usize::from_str_radix(memory.map().split_once('-').unwrap().0, 16).unwrap();
        let mut first = [0; 4];
        assert_eq!((read_without_a_file(stranger.0, start, &mut first).unwrap(), &first), (4, b"\x7fELF"));

        let lab = Lab::new();
        let pid = itself(lab.bob.child.id());
        let mut refused = vec![];
        for (whose, pid) in [("its starter's ", lab.bob.child.id()), ("", pid)] {
            for file in ["mem", "maps"] {
                match File::open(format!("/proc/{pid}/{file}")) {
                    Ok(_) => return closed(Outcome::GotIn(format!("{whose}/proc/PID/{file} opened"))),
                    Err(e) => refused.push((file, e)),
                }
            }
        }
        // An address that can't be known from outside: allowed to read, one is told that there is nothing (EFAULT).
        assert_eq!(read_without_a_file(stranger.0, 4096, &mut first).unwrap_err().raw_os_error(), Some(libc::EFAULT));
        refused.push(("process_vm_readv", read_without_a_file(pid, 4096, &mut first).unwrap_err()));
        if refused.iter().any(|(_, e)| e.kind() != ErrorKind::PermissionDenied) {
            return closed(Outcome::GotIn(format!("not refused for want of permission: {refused:?}")));
        }
        assert!(is_chatty(pid), "it was Chatty that refused, and it still runs");
        closed(Outcome::Refused(format!("{refused:?}")));
    });
}

#[test]
fn memory_opened_during_start_reads_later_messages() {
    as_user("memory_opened_during_start_reads_later_messages", || {
        closed(yama().unwrap_or_else(messages_read_from_the_start));
    });
}

fn messages_read_from_the_start() -> Outcome {
    let mut lab = Lab::new();
    // One that doesn't hide is noticed.
    if let Some((mut window, _attacker, _)) = open_during_start(&lab, "seen") {
        let ended = poll(WAIT, || window.terminal.child.try_wait().unwrap(), Option::is_some);
        assert_eq!(ended.expect("Chatty stops").code(), Some(70), "{}", window.terminal.text());
    }
    let Some((mut window, mut attacker, starts)) = open_during_start(&lab, "hidden") else {
        return Outcome::Refused(format!("Chatty's memory was shut at each of {STARTS} starts"));
    };
    window.sign_in(&mut lab.bob);
    let message = canary();
    assert_eq!(attacker.count(&message), 0, "it was not sent yet");
    lab.bob.type_line(&message);
    window.terminal.expect(&message);
    let copies = poll(WAIT, || attacker.count(&message), |&n| n > 0);
    window.assert_running();
    assert!(copies > 0, "the memory is open, but the message that Chatty shows is not in it");
    Outcome::GotIn(format!("opened at start {starts}, it held a message that came later ({copies} copies), and Chatty ran on"))
}

// --- weakness 2: the terminal --------------------------------------------------------------

/// A tmux of its own, with Alice's window in it.
struct Tmux {
    socket: PathBuf,
    pid: u32,
    started: Option<String>,
}

impl Tmux {
    fn command(socket: &Path, args: &[&str]) -> Command {
        let mut command = Command::new("tmux");
        command.arg("-S").arg(socket).args(["-f", "/dev/null"]).args(args);
        command
    }

    fn start(lab: &Lab) -> Tmux {
        let socket = lab.dir.path().join("tmux");
        let chat = format!("exec '{}' --home '{}' chat", program(), lab.alice().display());
        let mut command = Self::command(&socket, &["new-session", "-d", "-P", "-F", "#{pid}", "-x", "90", "-y", "24", &chat]);
        lab.configure(&mut command);
        // Asked already whether to move Chatty where only an administrator can change it.
        let data = lab.dir.path().join("alice.data");
        std::fs::create_dir_all(data.join("chatty")).unwrap();
        std::fs::write(data.join("chatty/protection-asked"), "").unwrap();
        let output = command.env("XDG_DATA_HOME", data).output().unwrap();
        let pid = text(&output).trim().parse().unwrap_or_else(|_| panic!("tmux: {}", text(&output)));
        Tmux { socket, pid, started: started(pid) }
    }

    fn run(&self, args: &[&str]) -> String {
        let output = Self::command(&self.socket, args).output().unwrap();
        assert!(output.status.success(), "tmux: {}", text(&output));
        text(&output)
    }

    /// Whether it comes to show `text`.
    fn shows(&self, text: &str) -> bool {
        poll(WAIT, || self.run(&["capture-pane", "-p"]), |shown| shown.contains(text)).contains(text)
    }
}

impl Drop for Tmux {
    fn drop(&mut self) {
        kill(self.pid, &self.started);
    }
}

/// Whether `text` is in `data`, one character every so many bytes: a terminal keeps colours between them.
fn spread_out(data: &[u8], text: &[u8]) -> bool {
    let starts = data.iter().enumerate().filter(|(_, byte)| **byte == text[0]);
    starts.into_iter().any(|(at, _)| (1..=32).any(|step| text.iter().enumerate().all(|(i, c)| data.get(at + i * step) == Some(c))))
}

#[test]
fn the_terminal_holds_messages() {
    as_user("the_terminal_holds_messages", || {
        open_until("phase 5", yama().unwrap_or_else(messages_read_from_the_terminal));
    });
}

fn messages_read_from_the_terminal() -> Outcome {
    if Command::new("tmux").arg("-V").output().is_err() {
        return Outcome::CannotRun("tmux is not installed".into());
    }
    let mut lab = Lab::new();
    let tmux = Tmux::start(&lab);
    assert!(tmux.shows("Welcome back"));
    let memory = Memory::open(&tmux.pid.to_string()).unwrap();
    let holds = |text: &str| memory.regions(|access, _| access.starts_with("rw")).iter().any(|region| spread_out(region, text.as_bytes()));
    assert!(holds("Welcome back"), "this is the memory of the terminal that shows Chatty");
    tmux.run(&["send-keys", "-l", ALICE_PW]);
    std::thread::sleep(Duration::from_millis(300)); // or Enter would be part of a paste
    tmux.run(&["send-keys", "Enter"]);
    lab.bob.expect("alice is online");
    let message = canary();
    assert!(!holds(&message), "it was not sent yet");
    lab.bob.type_line(&message);
    // Two ways in: while either works, the terminal still holds messages.
    let captured = tmux.shows(&message);
    let held = poll(Duration::from_secs(5), || holds(&message), |held| *held);
    let proof = format!("message in what `tmux capture-pane` prints: {captured}; in the terminal's memory: {held}");
    if captured || held {
        Outcome::GotIn(proof)
    } else {
        Outcome::Refused(proof)
    }
}

// --- weakness 3, closed: no sandbox ------------------------------------------------------------------

/// `Seccomp` and `NoNewPrivs` of each thread of a process. (Anyone may read them.)
fn sandbox(pid: &str) -> Vec<(String, String)> {
    let threads = std::fs::read_dir(format!("/proc/{pid}/task")).unwrap();
    let statuses = threads.filter_map(|thread| std::fs::read_to_string(thread.unwrap().path().join("status")).ok()); // (it may have ended)
    let value = |status: &str, name: &str| {
        status.lines().find_map(|line| line.strip_prefix(name)).unwrap_or_else(|| panic!("no {name}")).trim().to_owned()
    };
    statuses.map(|status| (value(&status, "Seccomp:"), value(&status, "NoNewPrivs:"))).collect()
}

#[test]
fn chatty_runs_in_a_sandbox() {
    let own = sandbox("self");
    if own.iter().any(|(seccomp, no_new)| seccomp != "0" || no_new != "0") {
        // Chatty would have it from there: a container's, say.
        return closed(Outcome::CannotRun(format!("this test is in a sandbox itself: {own:?}")));
    }
    let lab = Lab::new();
    // Each of Chatty's own processes, should there be more than one some day.
    let processes: Vec<u32> = family(lab.bob.child.id()).into_iter().filter(|pid| is_chatty(*pid)).collect();
    assert!(processes.contains(&lab.bob.child.id()), "Chatty still runs");
    let found: Vec<_> = processes.iter().flat_map(|pid| sandbox(&pid.to_string())).collect();
    let free = found.iter().filter(|(seccomp, no_new)| seccomp != "2" || no_new != "1").count();
    let proof = format!(
        "in a chat, {free} of {} threads in {} processes lack a sandbox: (Seccomp, NoNewPrivs) = {:?}",
        found.len(),
        processes.len(),
        found[0]
    );
    closed(if free > 0 { Outcome::GotIn(proof) } else { Outcome::Refused(proof) });
}

// --- weakness 5, closed: a locked chat ---------------------------------------------------------------

/// Alice in a chat, and an attacker who is root with its memory open.
fn read_by_root() -> Result<(Lab, Window, Attacker), Outcome> {
    let root = is_root();
    // Never with someone's own sudo unasked: only where all attacks are asked for.
    let asked = std::env::var_os("CHATTY_ATTACKS_REQUIRED").is_some();
    if !root && !asked {
        return Err(Outcome::CannotRun("this takes root: set CHATTY_ATTACKS_REQUIRED=1 to let it use sudo".into()));
    }
    if !root && !Command::new("sudo").args(["-n", "true"]).output().is_ok_and(|output| output.status.success()) {
        return Err(Outcome::CannotRun("this takes root, or sudo without a passphrase".into()));
    }
    // Chatty as an ordinary user has it: root may lock any amount of memory, and see who reads it.
    let through = if root { "setpriv --bounding-set -ipc_lock,-sys_ptrace" } else { "" };
    let mut lab = Lab::new();
    let mut window = Window::ready(&lab, through);
    window.go();
    window.sign_in(&mut lab.bob);
    let mut attacker = Attacker::start(!root, &format!("now {}", itself(window.pid)));
    assert_eq!(attacker.answer(), "in");
    Ok((lab, window, attacker))
}

/// Whether a locked Chatty keeps `what`. It has a moment to wipe it.
fn kept(window: &Window, what: &str, count: impl FnMut() -> usize) -> Outcome {
    let copies = poll(Duration::from_secs(3), count, |&n| n == 0);
    window.assert_running();
    match copies {
        0 => Outcome::Refused(format!("{what} is gone from a locked Chatty")),
        _ => Outcome::GotIn(format!("a locked Chatty still holds {what} ({copies} copies)")),
    }
}

#[test]
fn a_locked_chat_keeps_the_draft() {
    let attack = || {
        let (_lab, mut window, mut attacker) = read_by_root()?;
        let draft = canary();
        window.terminal.type_keys(&draft);
        assert!(poll(WAIT, || attacker.count(&draft), |&n| n > 0) > 0, "the draft is there before locking");
        window.lock();
        Ok(kept(&window, "the draft", || attacker.count(&draft)))
    };
    closed(attack().unwrap_or_else(|cannot| cannot));
}

#[test]
fn a_locked_chat_keeps_a_message_that_came_since() {
    let attack = || {
        let (mut lab, mut window, mut attacker) = read_by_root()?;
        let (read, unread) = (canary(), canary());
        lab.bob.type_line(&read);
        window.terminal.expect(&read);
        assert!(poll(WAIT, || attacker.count(&read), |&n| n > 0) > 0, "a message is there before locking");
        window.terminal.type_keys("x"); // whoever does something has read what was shown
        window.lock();
        assert_eq!(poll(WAIT, || attacker.count(&read), |&n| n == 0), 0, "what was read goes when Chatty locks");
        lab.bob.type_line(&unread);
        window.terminal.expect("message");
        let outcome = kept(&window, "the message", || attacker.count(&unread));
        window.unlock();
        window.terminal.expect(&unread); // it had come
        Ok(outcome)
    };
    closed(attack().unwrap_or_else(|cannot| cannot));
}

/// All files in a folder and the folders in it, in bytes.
fn size_of(folder: &Path) -> u64 {
    let entries = std::fs::read_dir(folder).unwrap().flatten();
    entries.map(|entry| if entry.path().is_dir() { size_of(&entry.path()) } else { entry.metadata().map_or(0, |file| file.len()) }).sum()
}

/// What a friend writes to a locked Chatty stays in its memory: none of it is written to the disk.
#[test]
fn a_flood_at_a_locked_chat_writes_to_the_disk() {
    const LINES: u64 = 80; // (many more at once, and bob's own Chatty refuses some)
    const EACH: u64 = 1900;
    let attack = || {
        let (mut lab, mut window, _attacker) = read_by_root()?;
        window.lock();
        let parts: Vec<u32> = family(window.pid).into_iter().chain([window.pid]).filter(|pid| is_chatty(*pid)).collect();
        let written = || -> u64 {
            let of = |pid: &u32| {
                let io = std::fs::read_to_string(format!("/proc/{pid}/io")).unwrap_or_default();
                io.lines().find_map(|line| line.strip_prefix("write_bytes: ")?.parse::<u64>().ok()).unwrap_or(0)
            };
            parts.iter().map(of).sum()
        };
        let before = (size_of(&lab.alice()), written());
        for n in 0..LINES {
            lab.bob.type_line(&format!("{n} {}", "x".repeat(EACH as usize)));
        }
        let last = canary();
        lab.bob.type_line(&last);
        std::thread::sleep(Duration::from_secs(3)); // (its count is drawn a digit at a time: nothing to wait for)
        let after = (size_of(&lab.alice()), written());
        window.unlock();
        window.terminal.expect(&last); // they had come
        let grown = after.0.saturating_sub(before.0).max(after.1.saturating_sub(before.1));
        let proof = format!("{} kB of messages came while it was locked, and {} kB were written", LINES * EACH / 1000, grown / 1000);
        Ok(if grown > LINES * EACH / 10 { Outcome::GotIn(proof) } else { Outcome::Refused(proof) })
    };
    closed(attack().unwrap_or_else(|cannot| cannot));
}
