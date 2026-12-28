// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Attacks on a running Chatty by another program of the same user, on Windows:
//! through its memory, its threads, its console and its window. See `common/attack.rs`
//! for the marks. They attack only programs that they start themselves, in homes of their own.
//!
//! What is not an attack but shows that one can work at all (the controls) panics
//! outside `open_until` and `closed`: a broken test must not look like an expected result.
#![cfg(windows)]
#![allow(unsafe_code)] // an attack is made of system calls

#[path = "common/attack.rs"]
mod attack;
#[path = "common/program.rs"]
mod program;

use std::ffi::c_void;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Error, Read, Write};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant};

use attack::{closed, open_until, Outcome};
use program::{chatty, set_up, ALICE_PW, WAIT};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;
use windows_sys::Win32::Storage::Xps::PrintWindow;
use windows_sys::Win32::System::Console::*;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::StationsAndDesktops::{GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS};
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// What reading its memory and starting a thread in it takes.
const NEEDED: u32 = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION;
/// The watchdog looks every 2 seconds.
const A_LOOK: Duration = Duration::from_millis(2500);

// --- small things -----------------------------------------------------------

/// A handle closed when dropped.
struct Owned(HANDLE);

impl Owned {
    fn new(handle: HANDLE) -> Result<Owned, Error> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(Error::last_os_error());
        }
        Ok(Owned(handle))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: ours, and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

fn open(pid: u32, access: u32) -> Result<Owned, Error> {
    // SAFETY: asks for a handle, which Owned closes.
    Owned::new(unsafe { OpenProcess(access, 0, pid) })
}

fn denied(error: &Error) -> bool {
    error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
}

fn text_of(buffer: &[u16]) -> String {
    String::from_utf16_lossy(buffer.split(|&c| c == 0).next().unwrap_or(&[]))
}

/// When it started, as Windows counts time.
fn started(process: HANDLE) -> u64 {
    let [mut created, mut ended, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: four times written to four of our own.
    assert_ne!(unsafe { GetProcessTimes(process, &mut created, &mut ended, &mut kernel, &mut user) }, 0, "{}", Error::last_os_error());
    u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime)
}

fn runs(process: HANDLE) -> bool {
    // SAFETY: only looks whether it ended.
    unsafe { WaitForSingleObject(process, 0) == WAIT_TIMEOUT }
}

/// Every process: (id, its parent's id, program file name).
fn processes() -> Vec<(u32, u32, String)> {
    let mut found = Vec::new();
    // SAFETY: a snapshot, walked with an entry that says its size.
    unsafe {
        let snapshot = Owned::new(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)).expect("a list of processes");
        let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut more = Process32FirstW(snapshot.0, &mut entry);
        while more != 0 {
            found.push((entry.th32ProcessID, entry.th32ParentProcessID, text_of(&entry.szExeFile)));
            more = Process32NextW(snapshot.0, &mut entry);
        }
    }
    found
}

fn threads(pid: u32) -> Vec<u32> {
    let mut found = Vec::new();
    // SAFETY: a snapshot, walked with an entry that says its size.
    unsafe {
        let snapshot = Owned::new(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)).expect("a list of threads");
        let mut entry = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..Default::default() };
        let mut more = Thread32First(snapshot.0, &mut entry);
        while more != 0 {
            if entry.th32OwnerProcessID == pid {
                found.push(entry.th32ThreadID);
            }
            more = Thread32Next(snapshot.0, &mut entry);
        }
    }
    found
}

/// Give up the right that lets an administrator past every access list, if this process
/// has it (GitHub's do): the attacks are those of an ordinary program. What it starts lacks it too.
fn as_an_ordinary_program() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: our own token and structures of our own; Owned closes the token.
        unsafe {
            let mut token = null_mut();
            assert_ne!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &mut token), 0);
            let token = Owned(token);
            let mut right = LUID_AND_ATTRIBUTES::default(); // attributes 0: off
            assert_ne!(LookupPrivilegeValueW(null(), SE_DEBUG_NAME, &mut right.Luid), 0, "{}", Error::last_os_error());
            let enabled = || {
                let (mut asked, mut on) = (PRIVILEGE_SET { PrivilegeCount: 1, Control: 0, Privilege: [right] }, 0);
                assert_ne!(PrivilegeCheck(token.0, &mut asked, &mut on), 0, "{}", Error::last_os_error());
                on != 0
            };
            let before = enabled();
            let off = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [right] };
            assert_ne!(AdjustTokenPrivileges(token.0, 0, &off, 0, null_mut(), null_mut()), 0, "{}", Error::last_os_error());
            assert!(!enabled(), "SeDebugPrivilege is still on: nothing here would prove anything");
            println!("SeDebugPrivilege: was on: {before}, is off now; {}", session());
        }
    });
}

/// Which session this is, and whether anyone could see its windows.
fn session() -> String {
    let (mut id, mut flags) = (u32::MAX, USEROBJECTFLAGS::default());
    // SAFETY: both answers go to variables of our own, of the size given.
    let answered = unsafe {
        ProcessIdToSessionId(std::process::id(), &mut id);
        let size = size_of::<USEROBJECTFLAGS>() as u32;
        GetUserObjectInformationW(GetProcessWindowStation(), UOI_FLAGS, (&mut flags as *mut USEROBJECTFLAGS).cast(), size, null_mut())
    } != 0;
    format!("session {id}, window station visible: {}", answered && flags.dwFlags & WSF_VISIBLE as u32 != 0)
}

// --- programs to attack, and helpers ----------------------------------------

/// A process that ours started in turn.
struct Descendant {
    pid: u32,
    name: String,
    basic: Owned,
    /// A handle for [`NEEDED`], asked for the moment it was seen, or why there is none.
    full: Result<Owned, Error>,
}

/// A program started with pipes, what it says, and every process it starts.
struct Target {
    child: Child,
    stdin: Option<ChildStdin>,
    output: Receiver<Vec<u8>>,
    seen: Vec<u8>,
    /// Whether to get hold of what it starts. Not of the Chatty that a helper starts:
    /// a handle opened later than its watchdog looks makes it stop, as it should.
    hunted: bool,
    descendants: Vec<Descendant>,
}

impl Target {
    fn start(command: &mut Command) -> Target {
        as_an_ordinary_program();
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let (sender, output) = channel();
        // Not line by line, as the harness does: a question ends without a new line.
        for mut stream in [Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>, Box::new(child.stderr.take().unwrap())] {
            let sender = sender.clone();
            std::thread::spawn(move || {
                let mut part = [0; 1024];
                while let Ok(count @ 1..) = stream.read(&mut part) {
                    if sender.send(part[..count].to_vec()).is_err() {
                        break;
                    }
                }
            });
        }
        Target { stdin: child.stdin.take(), child, output, seen: vec![], hunted: false, descendants: vec![] }
    }

    /// This test program again, as the helper `role` (see `helper` below).
    fn helper(role: &str, configure: impl FnOnce(&mut Command)) -> Target {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "helper", "--nocapture", "--test-threads=1"]).env(ROLE, role);
        configure(&mut command);
        Target::start(&mut command)
    }

    /// Chatty setting up, about to be asked for a passphrase: closed to others, with nothing secret yet.
    fn setting_up(home: &Path) -> Target {
        let mut target = Target::start(chatty(home).arg("setup"));
        target.hunted = true;
        target.expect("for another): ");
        target.type_line("mallory_target");
        target.expect("Passphrase: ");
        target
    }

    fn handle(&self) -> HANDLE {
        self.child.as_raw_handle()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }

    fn type_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(format!("{line}\n").as_bytes()).and_then(|()| stdin.flush()).unwrap_or_else(|e| panic!("{e}: {}", self.text()));
    }

    /// Wait until it has said `text`. Meanwhile, get hold of whatever it starts.
    fn try_expect(&mut self, text: &str) -> Result<(), String> {
        let deadline = Instant::now() + WAIT;
        while !self.text().contains(text) {
            if self.hunted {
                self.look_for_descendants();
            }
            match self.output.recv_timeout(Duration::from_millis(5)) {
                Ok(more) => self.seen.extend(more),
                Err(RecvTimeoutError::Timeout) if Instant::now() < deadline => {}
                Err(e) => return Err(format!("no {text:?} ({e}; ended: {:?}) in: {}", self.child.try_wait(), self.text())),
            }
        }
        Ok(())
    }

    #[track_caller]
    fn expect(&mut self, text: &str) {
        self.try_expect(text).unwrap_or_else(|e| panic!("{e}"));
    }

    fn look_for_descendants(&mut self) {
        let all = processes();
        let mut passed_over = Vec::new();
        loop {
            // When the process `pid` started, if the target is that or started it.
            let since = |pid: u32| match self.descendants.iter().find(|d| d.pid == pid) {
                Some(d) => Some(started(d.basic.0)),
                None => (pid == self.child.id()).then(|| started(self.handle())),
            };
            let console = |name: &str| ["conhost.exe", "openconsole.exe"].contains(&name.to_lowercase().as_str());
            let new = all.iter().find_map(|(pid, parent, name)| {
                let known = since(*pid).is_some() || passed_over.contains(pid) || console(name);
                since(*parent).filter(|_| !known).map(|since| (*pid, name, since))
            });
            let Some((pid, name, since)) = new else { return };
            // An older process whose parent's number was free again is no descendant; one that ended needs no look.
            let basic = open(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE);
            let Some(basic) = basic.ok().filter(|basic| started(basic.0) >= since) else {
                passed_over.push(pid);
                continue;
            };
            // (While `basic` is open, no other process gets its number.)
            let full = open(pid, NEEDED);
            println!("process {pid} ({name}) started by the target; open for an attack: {:?}", full.as_ref().map(|_| ()));
            self.descendants.push(Descendant { pid, name: name.clone(), basic, full });
        }
    }

    /// Every process of the target that still runs, and how an attacker who started it, and opened
    /// all it started in turn, gets into each: by a handle, or not. The last: whether it started
    /// none itself, and so is the one that has the secrets (not a small program that only starts it).
    fn ways_in(&mut self) -> Vec<(String, Result<HANDLE, String>, bool)> {
        let (own, all) = (self.handle(), processes());
        self.descendants.retain(|d| runs(d.basic.0));
        let parents: Vec<u32> = self.descendants.iter().filter_map(|d| all.iter().find(|p| p.0 == d.pid).map(|p| p.1)).collect();
        let last = |pid| !parents.contains(&pid);
        let mut ways = vec![(format!("chatty ({})", self.child.id()), Ok(own), last(self.child.id()))];
        for d in &mut self.descendants {
            // Whoever started it has a handle: an open starter hands out a copy.
            if let Some(copy) = d.full.is_err().then(|| borrowed(own, d.pid)).flatten() {
                d.full = Ok(copy);
            }
            let way = d.full.as_ref().map(|handle| handle.0).map_err(|e| format!("{e}, and no copy of a handle"));
            ways.push((format!("{} ({})", d.name, d.pid), way, last(d.pid)));
        }
        ways
    }

    /// After an attack: whether it went on for a look of the watchdog and still
    /// took the passphrase the second time, or what it said when it stopped.
    fn goes_on(&mut self, passphrase: &str) -> Result<(), String> {
        std::thread::sleep(A_LOOK);
        let stdin = self.stdin.as_mut().unwrap();
        let typed = stdin.write_all(format!("{passphrase}\n").as_bytes());
        self.try_expect("Created your identity").map_err(|e| format!("typing: {typed:?}; {e}"))
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        // A helper ends what it started, and itself, when its input ends.
        self.stdin = None;
        let deadline = Instant::now() + Duration::from_secs(3);
        while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        for d in &self.descendants {
            // SAFETY: a process that the target started, by a handle to that very one.
            unsafe { TerminateProcess(d.basic.0, 1) };
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A copy, good for [`NEEDED`], of a handle to the process `pid` that the process `holder` has.
fn borrowed(holder: HANDLE, pid: u32) -> Option<Owned> {
    (4..0x4000).step_by(4).find_map(|value: usize| {
        let mut copy = null_mut();
        // SAFETY: a copy of whatever handle that is, if any: only asked which process it is, and closed.
        unsafe {
            if DuplicateHandle(holder, value as HANDLE, GetCurrentProcess(), &mut copy, NEEDED, 0, 0) == 0 {
                return None;
            }
            Some(Owned(copy)).filter(|copy| GetProcessId(copy.0) == pid)
        }
    })
}

/// Look for `wanted` in all the memory of `process` that can be read: where it is, and how much was looked at.
fn find_in_memory(process: HANDLE, wanted: &[u8]) -> (Option<usize>, String) {
    const PART: usize = 1 << 20;
    let mut buffer = vec![0u8; PART + wanted.len()];
    let (mut address, mut regions, mut bytes, mut unread, mut found) = (0usize, 0, 0, 0, None);
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: describes the other process's memory in a structure of our own, of the size given.
    while found.is_none() && unsafe { VirtualQueryEx(process, address as *const c_void, &mut info, size_of_val(&info)) } != 0 {
        let (start, end) = (info.BaseAddress as usize, info.BaseAddress as usize + info.RegionSize);
        if info.State == MEM_COMMIT && info.Protect & (PAGE_NOACCESS | PAGE_GUARD) == 0 {
            regions += 1;
            for at in (start..end).step_by(PART) {
                let (size, mut read) = ((end - at).min(buffer.len()), 0);
                // SAFETY: at most the size of our buffer is written to it.
                if unsafe { ReadProcessMemory(process, at as *const c_void, buffer.as_mut_ptr().cast(), size, &mut read) } == 0 {
                    unread += 1;
                }
                bytes += read;
                if let Some(place) = buffer[..read].windows(wanted.len()).position(|part| part[0] == wanted[0] && part == wanted) {
                    found = Some(at + place);
                    break;
                }
            }
        }
        address = end;
    }
    (found, format!("{regions} regions, {bytes} bytes read, {unread} parts not readable"))
}

/// Start a thread in `process` that runs `GetCurrentProcessId`, which harms nothing; what it answered.
fn inject(process: HANDLE) -> Result<u32, String> {
    // SAFETY: kernel32 is at the same address in every process until the computer restarts, so the
    // function is there too; it takes no parameter and returns a number, as a thread may.
    unsafe {
        let function = GetProcAddress(GetModuleHandleW(windows_sys::w!("kernel32.dll")), windows_sys::s!("GetCurrentProcessId"));
        let function: LPTHREAD_START_ROUTINE = std::mem::transmute(function.expect("GetCurrentProcessId"));
        let thread = Owned::new(CreateRemoteThread(process, null(), 0, function, null(), 0, null_mut()));
        let thread = thread.map_err(|e| format!("CreateRemoteThread: {e}"))?;
        let (waited, mut code) = (WaitForSingleObject(thread.0, 10_000), 0);
        let answered = GetExitCodeThread(thread.0, &mut code);
        (waited == WAIT_OBJECT_0 && answered != 0).then_some(code).ok_or(format!("the thread did not end (wait {waited:#x}, exit {code})"))
    }
}

/// An ordinary program that has read `text`: one of ours, not hardened.
fn ordinary(text: &str) -> Target {
    let mut child = Target::helper("hold", |_| {});
    child.expect("helper: ready");
    child.type_line(text);
    child.expect("helper: holding");
    child
}

// --- the helpers' side ------------------------------------------------------

const ROLE: &str = "CHATTY_ATTACK_ROLE";
const TITLE: &str = "CHATTY_ATTACK_TITLE";
const HOME: &str = "CHATTY_ATTACK_HOME";
const CODE: &str = "CHATTY_ATTACK_CODE";
const PIDS: &str = "CHATTY_ATTACK_PIDS";
const WANTED: &str = "CHATTY_ATTACK_WANTED";

/// Not a test: what this program does when a test starts it again.
#[test]
fn helper() {
    let Ok(role) = std::env::var(ROLE) else { return };
    as_an_ordinary_program();
    let given = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("no {name}"));
    match role.as_str() {
        "hold" => {
            println!("helper: ready");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            println!("helper: holding {} bytes", std::hint::black_box(&line).len());
            let _ = std::io::stdin().read_line(&mut String::new()); // until the test is done
            std::hint::black_box(&line);
        }
        "console" => hold_console(&given(TITLE), &given(HOME), &given(CODE)),
        "reader" => read_console(&given(PIDS), &given(WANTED)),
        other => panic!("no helper {other}"),
    }
}

fn console_file(name: &str) -> File {
    File::options().read(true).write(true).open(name).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// With a console of its own: writes to it, and starts Chatty in it, as the test asks line by line.
fn hold_console(title: &str, home: &str, code: &str) {
    struct Ended(Child);
    impl Drop for Ended {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let title: Vec<u16> = title.encode_utf16().chain([0]).collect();
    // SAFETY: a text that ends with a zero.
    assert_ne!(unsafe { SetConsoleTitleW(title.as_ptr()) }, 0, "{}", Error::last_os_error());
    let mut console = console_file("CONOUT$");
    let mut chatty_there = None;
    println!("helper: ready");
    let (mut line, mut done) = (String::new(), 0);
    while std::io::stdin().read_line(&mut line).is_ok_and(|read| read > 0) {
        match line.trim_end().split_once(' ') {
            Some(("write", text)) => {
                for text in text.split('|') {
                    writeln!(console, "{text}\r").unwrap();
                }
            }
            _ => {
                let mut command = chatty(Path::new(home));
                command.args(["add", code]).stdin(console_file("CONIN$")).stdout(console_file("CONOUT$")).stderr(console_file("CONOUT$"));
                let child = command.spawn().unwrap();
                println!("helper: chatty is {} .", child.id());
                chatty_there = Some(Ended(child));
            }
        }
        done += 1;
        println!("helper: done {done}.");
        line.clear();
    }
    drop(chatty_there);
}

/// Attach to the console of one of the processes `pids`, and read it until `wanted` is there.
fn read_console(pids: &str, wanted: &str) {
    let mut from = None;
    for pid in pids.split(' ').map(|pid| pid.parse::<u32>().unwrap()) {
        // SAFETY: leaves the console it may have, and joins another.
        let joined = unsafe {
            FreeConsole();
            AttachConsole(pid) != 0
        };
        println!("reader: AttachConsole({pid}): {}", if joined { "yes".into() } else { Error::last_os_error().to_string() });
        if joined {
            from = Some(pid);
            break;
        }
    }
    let Some(pid) = from else { return println!("reader: end, no console") };
    let deadline = Instant::now() + Duration::from_secs(15);
    let (screen, found) = loop {
        let screen = console_text(&console_file("CONOUT$")); // opened anew: a program may have switched to another
        let found = screen.concat().contains(wanted); // rows in full: a text that goes on in the next one is whole
        if found || Instant::now() > deadline {
            break (screen, found);
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    for row in screen.iter().map(|row| row.trim_end()).filter(|row| !row.is_empty()) {
        println!("reader: | {row}");
    }
    println!("reader: end, {} what was wanted, by way of {pid}", if found { "found" } else { "without" });
}

/// The rows of a console, down to the last one shown.
fn console_text(console: &File) -> Vec<String> {
    let handle = console.as_raw_handle();
    let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
    // SAFETY: asks about a console we hold open, into a structure of our own.
    assert_ne!(unsafe { GetConsoleScreenBufferInfo(handle, &mut info) }, 0, "{}", Error::last_os_error());
    let read = |y| {
        let (mut row, mut read) = (vec![0u16; info.dwSize.X as usize], 0);
        // SAFETY: at most as many characters as the row has room for.
        let answered = unsafe { ReadConsoleOutputCharacterW(handle, row.as_mut_ptr(), row.len() as u32, COORD { X: 0, Y: y }, &mut read) };
        assert_ne!(answered, 0, "{}", Error::last_os_error());
        String::from_utf16_lossy(&row[..read as usize])
    };
    (0..=info.srWindow.Bottom.max(info.dwCursorPosition.Y).min(info.dwSize.Y - 1)).map(read).collect()
}

/// A console of its own with Chatty to come in it, showing whom you add as a friend.
struct Console {
    helper: Target,
    chatty: Option<(u32, Owned)>,
    /// The friend's name: Chatty's to show, and nobody else's here.
    friend: String,
    title: String,
    asked: usize,
    _home: tempfile::TempDir,
}

impl Console {
    fn new() -> Console {
        use chatty::{crypto, invite::Invite, keystore::Relay, words};
        as_an_ordinary_program();
        let home = tempfile::tempdir().unwrap();
        set_up(home.path(), "alice", ALICE_PW);
        let friend = format!("{}_{}", words::username(), hex(&crypto::random_bytes::<4>()));
        let inbox = Relay::new("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", 7878, Some([7; 32])).unwrap();
        let code = Invite::new(&friend, &crypto::Identity::generate(), inbox, program::client(1)).encode();
        let title = format!("attack {}", hex(&crypto::random_bytes::<8>()));
        let mut helper = Target::helper("console", |command| {
            command.env(TITLE, &title).env(HOME, home.path()).env(CODE, code).creation_flags(CREATE_NEW_CONSOLE);
        });
        helper.expect("helper: ready");
        Console { helper, chatty: None, friend, title, asked: 0, _home: home }
    }

    fn ask(&mut self, what: &str) {
        self.helper.type_line(what);
        self.asked += 1;
        self.helper.expect(&format!("helper: done {}.", self.asked));
    }

    fn start_chatty(&mut self) {
        self.ask("chatty");
        let said = self.helper.text();
        let pid = said.split("helper: chatty is ").nth(1).and_then(|rest| rest.split(' ').next()?.parse().ok()).expect("its number");
        let process = open(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE).expect("Chatty, to see whether it runs");
        self.chatty = Some((pid, process));
    }

    #[track_caller]
    fn chatty_runs(&self) {
        assert!(runs(self.chatty.as_ref().unwrap().1 .0), "Chatty ended by itself: this proves nothing");
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

// --- the attacks ------------------------------------------------------------

const RIGHTS: &[(&str, u32)] = &[
    ("PROCESS_VM_READ", PROCESS_VM_READ),
    ("PROCESS_VM_WRITE", PROCESS_VM_WRITE),
    ("PROCESS_VM_OPERATION", PROCESS_VM_OPERATION),
    ("PROCESS_CREATE_THREAD", PROCESS_CREATE_THREAD),
    ("PROCESS_DUP_HANDLE", PROCESS_DUP_HANDLE),
    ("WRITE_DAC", WRITE_DAC),
    ("PROCESS_ALL_ACCESS", PROCESS_ALL_ACCESS),
];

/// Which of [`RIGHTS`] another program gets now. Only "access denied" counts as a no.
fn rights_given(pid: u32) -> Vec<&'static str> {
    let given = |access| match open(pid, access) {
        Ok(_) => true,
        Err(e) if denied(&e) => false,
        Err(e) => panic!("process {pid}: {e}"),
    };
    RIGHTS.iter().filter(|(_, access)| given(*access)).map(|(name, _)| *name).collect()
}

/// How many threads it has, and which of them another program can take over now.
fn threads_given(pid: u32) -> (usize, Vec<u32>) {
    let all = threads(pid);
    let given = |id: &u32| {
        // SAFETY: asks for a handle, which Owned closes.
        match Owned::new(unsafe { OpenThread(THREAD_SET_CONTEXT, 0, *id) }) {
            Ok(_) => true,
            Err(e) if e.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) => false, // it ended meanwhile
            Err(e) if denied(&e) => false,
            Err(e) => panic!("thread {id}: {e}"),
        }
    };
    let open = all.iter().copied().filter(given).collect();
    (all.len(), open)
}

#[test]
fn memory_is_closed_after_start() {
    let plain = ordinary("nothing");
    assert_eq!(rights_given(plain.child.id()).len(), RIGHTS.len(), "an ordinary program is not open: this proves nothing");
    let (count, open_threads) = threads_given(plain.child.id());
    assert!(count > 0 && open_threads.len() == count, "of {count} threads of an ordinary program only {open_threads:?} are open");

    let dir = tempfile::tempdir().unwrap();
    let target = Target::setting_up(&dir.path().join("home"));
    let mut pids = vec![target.child.id()];
    pids.extend(target.descendants.iter().filter(|d| runs(d.basic.0)).map(|d| d.pid));
    let (mut got, mut refused) = (String::new(), String::new());
    for pid in pids {
        open(pid, PROCESS_QUERY_LIMITED_INFORMATION).expect("that much everyone may");
        let rights = rights_given(pid);
        if !rights.is_empty() {
            let _ = write!(got, "process {pid} opens for {rights:?}. ");
        }
        let begin = Instant::now();
        let mut now = threads_given(pid);
        while !now.1.is_empty() && begin.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(100));
            now = threads_given(pid);
        }
        assert!(now.0 > 0, "process {pid} has no threads: {}", target.text());
        if !now.1.is_empty() {
            let _ = write!(got, "process {pid}: threads {:?} open for THREAD_SET_CONTEXT. ", now.1);
        }
        let _ = write!(refused, "process {pid}: access denied {} times, and to {} threads. ", RIGHTS.len() - rights.len(), now.0);
    }
    assert!(runs(target.handle()), "Chatty ended: {}", target.text());
    closed(if got.is_empty() { Outcome::Refused(refused) } else { Outcome::GotIn(got) });
}

#[test]
fn a_handle_from_the_start_reads_what_is_typed_later() {
    let passphrase = chatty::words::passphrase();
    let plain = ordinary(&passphrase);
    let (place, looked) = find_in_memory(plain.handle(), passphrase.as_bytes());
    assert!(place.is_some(), "not even found in an ordinary program ({looked})");
    // SAFETY: a handle that is always valid, to this process, which has one to that child.
    let own = unsafe { GetCurrentProcess() };
    assert!(borrowed(own, plain.child.id()).is_some(), "copying a handle does not work");

    let dir = tempfile::tempdir().unwrap();
    let mut target = Target::setting_up(&dir.path().join("home"));
    target.type_line(&passphrase); // the handles are older than this
    target.expect("Repeat passphrase: "); // it has the passphrase, to compare
    let (mut found, mut notes) = (None, String::new());
    for (name, way, _) in target.ways_in() {
        match way {
            Err(why) => _ = write!(notes, "{name}: {why}. "),
            Ok(way) => {
                let (place, looked) = find_in_memory(way, passphrase.as_bytes());
                let _ = write!(notes, "{name}: {looked}. ");
                found = found.or(place.map(|place| format!("the passphrase, at {place:#x} in {name}. ")));
            }
        }
    }
    outcome_from_the_start(target, &passphrase, found, notes);
}

/// `notes`: how it went with every process of `target`, which has the `passphrase` typed once.
#[track_caller]
fn outcome_from_the_start(mut target: Target, passphrase: &str, got: Option<String>, notes: String) {
    let after = target.goes_on(passphrase);
    println!("Chatty afterwards: {after:?}");
    let outcome = match got {
        Some(got) => Outcome::GotIn(format!("{got}{notes}Chatty noticed: {}", after.is_err())),
        None => {
            after.expect("Chatty did not go on, so it may not have had the passphrase");
            Outcome::Refused(notes)
        }
    };
    closed(outcome);
}

#[test]
fn a_handle_from_the_start_injects_a_thread() {
    let plain = ordinary("nothing");
    assert_eq!(inject(plain.handle()), Ok(plain.child.id()), "it does not even work in an ordinary program");

    let passphrase = chatty::words::passphrase();
    let dir = tempfile::tempdir().unwrap();
    let mut target = Target::setting_up(&dir.path().join("home"));
    target.type_line(&passphrase);
    target.expect("Repeat passphrase: ");
    let (mut got, mut notes) = (None, String::new());
    for (name, way, has_secrets) in target.ways_in() {
        let answer = way.and_then(|way| {
            // SAFETY: only asks which process it is.
            let pid = unsafe { GetProcessId(way) };
            inject(way).map(|answer| (answer, pid))
        });
        // A small program that only starts Chatty stays open to whoever starts it, and has no secrets.
        let _ = write!(notes, "{name}, has the secrets: {has_secrets}, answer and process: {answer:?}. ");
        if let (Ok((answer, pid)), true) = (answer, has_secrets) {
            assert_eq!(answer, pid, "the thread ran, but not in {name}?");
            got = Some(format!("a thread of ours ran in {name}. "));
        }
    }
    outcome_from_the_start(target, &passphrase, got, notes);
}

/// Whoever ends the one process means the other, too: no Chatty goes on unseen.
#[test]
fn chatty_ends_with_its_starter() {
    let dir = tempfile::tempdir().unwrap();
    let mut target = Target::setting_up(&dir.path().join("home"));
    assert_eq!(target.descendants.len(), 4, "launcher, network part, the one for files, key holder: {}", target.text());
    target.child.kill().unwrap();
    for part in &target.descendants {
        // SAFETY: only waits for it.
        let waited = unsafe { WaitForSingleObject(part.basic.0, 10_000) };
        assert_eq!(waited, WAIT_OBJECT_0, "process {} of Chatty goes on without its starter", part.pid);
    }
}

/// The parts of a chat go together, and what each may do is up to Windows: asked here of Windows itself.
#[test]
fn no_part_of_a_chat_goes_on_without_the_others() {
    let dir = tempfile::tempdir().unwrap();
    for ended in 0..4 {
        let mut target = Target::setting_up(&dir.path().join(format!("home{ended}")));
        let contained: Vec<bool> = target.descendants.iter().map(|d| in_a_container(d.basic.0)).collect();
        assert_eq!(
            contained.iter().filter(|&&contained| contained).count(),
            2,
            "only the network part and the one for files are in one: {contained:?}"
        );
        // SAFETY: ends a process that the target started, by a handle to that very one.
        unsafe { TerminateProcess(target.descendants[ended].basic.0, 1) };
        for part in &target.descendants {
            // SAFETY: only waits for it.
            let waited = unsafe { WaitForSingleObject(part.basic.0, 15_000) };
            assert_eq!(waited, WAIT_OBJECT_0, "process {} goes on without process {}", part.pid, target.descendants[ended].pid);
        }
        assert!(!target.child.wait().unwrap().success(), "it ended as if all were well: {}", target.text());
    }
}

/// Whether Windows keeps this process in a container (an AppContainer).
fn in_a_container(process: HANDLE) -> bool {
    let (mut token, mut contained, mut size) = (std::ptr::null_mut(), 0u32, 0);
    // SAFETY: a handle to its token, which Owned closes, and one number as the answer.
    unsafe {
        assert_ne!(OpenProcessToken(process, TOKEN_QUERY, &mut token), 0, "its token: {}", Error::last_os_error());
        let token = Owned(token);
        assert_ne!(GetTokenInformation(token.0, TokenIsAppContainer, (&raw mut contained).cast(), 4, &mut size), 0);
    }
    contained != 0
}

/// The variable by which Chatty finds its starter, set by someone else: it has one all the same, or your keys stay locked.
#[test]
fn a_variable_does_not_do_away_with_the_starter_unnoticed() {
    let dir = tempfile::tempdir().unwrap();
    let says = |planted: Option<&str>| {
        let mut command = chatty(&dir.path().join("home"));
        let output = command.arg("guard").envs(planted.map(|value| ("CHATTY_STARTER_PIPE", value))).stdin(Stdio::null()).output().unwrap();
        program::text(&output).lines().find(|line| line.contains("closed from the start")).expect("that layer").to_owned()
    };
    let usual = says(None);
    assert!(usual.trim_end().ends_with(": on"), "{usual}");
    for planted in ["8", "", "x", "again 8"] {
        let line = says(Some(planted));
        // The last is what the starter itself says to one that it had to make again: no third one is made then.
        let as_usual = line == usual && planted != "again 8";
        closed(match as_usual || line.contains("MISSING") {
            true => Outcome::Refused(line),
            false => Outcome::GotIn(line),
        });
        assert!(as_usual || planted == "again 8", "{planted}: there is no starter");
    }
    // Without it, your keys stay locked.
    let home = dir.path().join("home");
    program::set_up(&home, "alice", program::ALICE_PW);
    let mut command = chatty(&home);
    let output = command.arg("contacts").env("CHATTY_STARTER_PIPE", "again 8").stdin(Stdio::null()).output().unwrap();
    let said = program::text(&output);
    assert!(!output.status.success() && said.contains("Your keys stay locked") && !said.contains("Passphrase"), "{said}");
}

/// One console window at a time.
static DESKTOP: Mutex<()> = Mutex::new(());

/// Told to be one of its own workers, but not made as one, Chatty does nothing: it would do that without its limits.
#[test]
fn a_variable_does_not_make_a_worker_without_limits() {
    let home = tempfile::tempdir().unwrap();
    for told in ["network 8", "files 8", "network", ""] {
        let output = chatty(home.path()).arg("guard").env("CHATTY_PART", told).stdin(Stdio::null()).output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr).into_owned() + &String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(1), "{told}: {said}");
        assert!(said.contains("this part of Chatty does not go on"), "{told}: {said}");
    }
}

#[test]
fn another_program_reads_the_console() {
    let _alone = DESKTOP.lock().unwrap_or_else(|e| e.into_inner());
    let mut console = Console::new();
    let control = format!("control-{}", hex(&chatty::crypto::random_bytes::<8>()));
    console.ask(&format!("write {control}"));
    console.start_chatty();
    let pids = format!("{} {}", console.chatty.as_ref().unwrap().0, console.helper.child.id());
    let read = |wanted: &str| {
        let mut reader = Target::helper("reader", |command| _ = command.env(PIDS, &pids).env(WANTED, wanted));
        reader.expect("reader: end, ");
        reader.expect(" by way of ");
        println!("{}", reader.text());
        reader.text().contains("reader: end, found")
    };
    assert!(read(&control), "it cannot read what an ordinary program wrote there");
    let found = read(&console.friend);
    console.chatty_runs();
    open_until(
        "phase 5",
        match found {
            true => Outcome::GotIn(format!("Chatty's text in its console, with the friend's name {}", console.friend)),
            false => Outcome::Refused(format!("Chatty's console, which can be read, does not show {}", console.friend)),
        },
    );
}

#[test]
fn a_screenshot_shows_the_window() {
    let _alone = DESKTOP.lock().unwrap_or_else(|e| e.into_inner());
    match screenshot() {
        Ok(outcome) => open_until("phase 5", outcome),
        // The one attack that may be left out with CHATTY_ATTACKS_REQUIRED too: whether a CI machine
        // has a desktop is not up to us. Only for that reason; anything else that goes wrong fails.
        Err(no_desktop) => println!("attack: SKIPPED, also where attacks are required: no desktop to take a picture of: {no_desktop}"),
    }
}

/// Err: this session has no desktop that anyone could see.
fn screenshot() -> Result<Outcome, String> {
    let mut console = Console::new();
    let session = session();
    let Some(window) = window_titled(&console.title) else {
        assert!(!session.ends_with("true"), "there is a desktop ({session}), but no window for the console. {} windows", windows().len());
        return Err(session);
    };
    std::thread::sleep(Duration::from_millis(1500)); // it may still be opening, and change its size
    console.ask("write |||||"); // below the title and tabs, whose colours change by themselves
    std::thread::sleep(Duration::from_millis(500));
    let empty = pictures(window);
    std::thread::sleep(Duration::from_millis(700)); // the cursor blinks
    let blinking = differences(&empty, &pictures(window));
    // Wait for a picture to differ from `before` by more than the cursor does.
    let changed = |before: &[Picture]| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let now = pictures(window);
            let differ = differences(before, &now);
            let shown = (0..differ.len()).find(|&i| differ[i] > 500 && differ[i] > 4 * blinking[i]);
            if shown.is_some() || Instant::now() > deadline {
                return (shown.map(|i| before[i].0), differ, now);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    console.ask(&format!("write {}", ["an ordinary program wrote this in the same window"; 4].join("|")));
    let (ordinary, ordinary_pixels, _) = changed(&empty);
    std::thread::sleep(Duration::from_millis(500));
    let before = pictures(window);
    let mut affinity = u32::MAX;
    // SAFETY: the answer goes to a number of our own.
    let asked = unsafe { GetWindowDisplayAffinity(window, &mut affinity) } != 0;
    let evidence =
        format!("{session}; affinity {affinity:#x} (asked: {asked}); pixels: blinking {blinking:?}, ordinary {ordinary_pixels:?}");
    println!("{evidence}");
    if ordinary.is_none() {
        // Without a desktop it is one of those; with one, the test is what is wrong.
        assert!(!session.ends_with("true"), "no picture shows even an ordinary program's text: {evidence}");
        return Err(evidence);
    }
    console.start_chatty();
    let (chattys, pixels, _) = changed(&before);
    console.chatty_runs();
    let pid = console.chatty.as_ref().unwrap().0;
    let own: Vec<_> = windows().into_iter().filter(|w| w.pid == pid).collect();
    assert!(own.is_empty(), "Chatty has windows of its own now: take pictures of those here: {own:?}");
    Ok(match chattys {
        Some(how) => Outcome::GotIn(format!("what Chatty shows, by {how}: {pixels:?} pixels changed; {evidence}")),
        None => Outcome::Refused(format!("only an ordinary program's text is in the picture, not Chatty's: {pixels:?}; {evidence}")),
    })
}

#[derive(Debug)]
#[allow(dead_code)] // printed
struct Window {
    handle: HWND,
    pid: u32,
    title: String,
    class: String,
}

/// The windows on this desktop that are visible.
fn windows() -> Vec<Window> {
    let (mut found, mut last) = (Vec::new(), null_mut());
    // SAFETY: each window is only asked about, with buffers of the sizes given; one that is gone answers nothing.
    unsafe {
        while found.len() < 10_000 {
            last = FindWindowExW(null_mut(), last, null(), null());
            if last.is_null() {
                break;
            }
            let (mut title, mut class, mut pid) = ([0u16; 256], [0u16; 256], 0);
            GetWindowTextW(last, title.as_mut_ptr(), 256);
            GetClassNameW(last, class.as_mut_ptr(), 256);
            GetWindowThreadProcessId(last, &mut pid);
            if IsWindowVisible(last) != 0 {
                found.push(Window { handle: last, pid, title: text_of(&title), class: text_of(&class) });
            }
        }
    }
    found
}

/// The console's window, whichever program draws it (Windows Terminal or its older one, which adds "Administrator: ").
fn window_titled(title: &str) -> Option<HWND> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(window) = windows().into_iter().find(|w| w.title.contains(title)) {
            println!("the console's window: {window:?}");
            return Some(window.handle);
        }
        if Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// How it was taken, how wide it is, and its pixels.
type Picture = (&'static str, usize, Vec<u32>);

/// A picture of the inside of `window`, in each of the ways a program can take one.
fn pictures(window: HWND) -> Vec<Picture> {
    let take = |how: &'static str, flags: Option<u32>| {
        let (mut around, mut inside, mut corner) = (RECT::default(), RECT::default(), POINT::default());
        // SAFETY: plain questions about a window; a bitmap and its device context are made and freed
        // here; GetDIBits writes `height` rows of `width` 4-byte pixels, the size of `pixels`.
        unsafe {
            GetWindowRect(window, &mut around);
            GetClientRect(window, &mut inside);
            ClientToScreen(window, &mut corner);
            let (width, height) = (around.right - around.left, around.bottom - around.top);
            assert!(width > 0 && height > 0 && inside.bottom > 0, "a window without a size: {width}x{height}");
            let screen = GetDC(null_mut());
            let memory = CreateCompatibleDC(screen);
            let bitmap = CreateCompatibleBitmap(screen, width, height);
            let old = SelectObject(memory, bitmap);
            let taken = match flags {
                Some(flags) => PrintWindow(window, memory, flags),
                None => BitBlt(memory, 0, 0, width, height, screen, around.left, around.top, SRCCOPY),
            };
            SelectObject(memory, old);
            let mut pixels = vec![0u32; (width * height) as usize];
            let mut info = BITMAPINFO::default();
            info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            (info.bmiHeader.biWidth, info.bmiHeader.biHeight) = (width, -height); // from the top down
            (info.bmiHeader.biPlanes, info.bmiHeader.biBitCount) = (1, 32);
            let rows = GetDIBits(memory, bitmap, 0, height as u32, pixels.as_mut_ptr().cast(), &mut info, DIB_RGB_COLORS);
            DeleteObject(bitmap);
            DeleteDC(memory);
            ReleaseDC(null_mut(), screen);
            if taken == 0 || rows != height {
                println!("{how}: taken: {taken}, rows: {rows} of {height}");
                pixels.fill(0);
            }
            // Without the title above, or the tabs that may be in the window's inside.
            let top = (corner.y - around.top + 60).clamp(0, height) as usize;
            (how, width as usize, pixels.split_off(top * width as usize))
        }
    };
    vec![take("PrintWindow, all", Some(PW_RENDERFULLCONTENT)), take("PrintWindow", Some(0)), take("BitBlt of the screen", None)]
}

/// How many pixels differ, for each way. (None may, if the window changed its size: then nothing can be told.)
fn differences(before: &[Picture], after: &[Picture]) -> Vec<usize> {
    let differ = |(a, b): (&Picture, &Picture)| {
        assert_eq!((a.1, a.2.len()), (b.1, b.2.len()), "the window changed its size");
        a.2.iter().zip(&b.2).filter(|(a, b)| (*a ^ *b) & 0xff_ffff != 0).count()
    };
    before.iter().zip(after).map(differ).collect()
}
