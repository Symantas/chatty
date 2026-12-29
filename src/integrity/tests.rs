// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

use super::tools::tool_named;
use super::*;
use std::process::{Command, ExitStatus};

const CHILD: &str = "CHATTY_INTEGRITY_CHILD";

/// Run test `name` again in a child process, where tampering may end it.
fn in_child(name: &str) -> ExitStatus {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("integrity::tests::{name}"), "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .env_remove(ALLOW_DEBUGGING)
        .status()
        .unwrap()
}

/// The same, with what it wrote to standard error.
fn in_child_heard(name: &str) -> (ExitStatus, String) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("integrity::tests::{name}"), "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .env_remove(ALLOW_DEBUGGING)
        .output()
        .unwrap();
    (output.status, String::from_utf8_lossy(&output.stderr).into_owned())
}

/// Whether this is the child process. If so, it ends in any case after a while:
/// what it tests may be that nothing holds it up.
fn is_child() -> bool {
    let child = std::env::var_os(CHILD).is_some();
    if child {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(30));
            eprintln!("the child took too long");
            std::process::abort();
        });
    }
    child
}

/// Wait for the watchdog; returning means it missed the tampering.
fn wait_for_the_watchdog() -> ! {
    std::thread::sleep(INTERVAL * 3);
    eprintln!("the watchdog did not notice");
    std::process::exit(1)
}

#[test]
fn a_normal_process_raises_no_alarm() {
    if is_child() {
        crate::hardening::harden_process();
        let _key = crate::crypto::Identity::generate(); // a key in guarded memory
        assert_eq!(check_now(), Ok(()));
        std::thread::sleep(INTERVAL + INTERVAL / 2); // and the watchdog stays quiet
        assert_eq!(check_now(), Ok(()));
        return;
    }
    assert!(in_child("a_normal_process_raises_no_alarm").success());
}

#[test]
fn findings_are_told_each_on_a_line_of_its_own() {
    assert_eq!(Findings::new(Vec::new()), None);
    let key = Finding::SecretModified;
    // One reads as it always did, and what was found twice counts once.
    let one = Findings::new(vec![key.clone(), key.clone()]).unwrap();
    assert_eq!(one.to_string(), key.to_string());
    let two = Findings::new(vec![key.clone(), Finding::Hardware("a board".into())]).unwrap();
    assert_eq!(two.to_string(), format!("2 signs of tampering\n  - {key}\n  - a board"));
    // A program cannot add a line, or write to the terminal, with its name.
    let named = Findings::new(vec![key, Finding::ForeignAccess("x\n  - \u{1b}[2Jy".into())]).unwrap().to_string();
    assert_eq!(named.lines().count(), 3, "{named}");
    assert!(!named.contains('\u{1b}'), "{named}");
    let many = Findings::new((0..25).map(|n| Finding::Hardware(format!("board {n}"))).collect()).unwrap().to_string();
    assert!(many.starts_with("25 signs") && many.contains("board 9\n  - and 15 more") && !many.contains("board 10"), "{many}");
}

#[test]
fn what_is_to_be_done_before_chatty_stops_is_and_cannot_hold_it_up() {
    if is_child() {
        before_stop(|| eprintln!("the first was done"));
        before_stop(|| loop {
            std::thread::park();
        });
        tamper(Finding::SecretModified);
    }
    let (status, said) = in_child_heard("what_is_to_be_done_before_chatty_stops_is_and_cannot_hold_it_up");
    assert_eq!(status.code(), Some(TAMPER_EXIT), "{said}");
    assert!(said.contains("the first was done"), "{said}");
    assert!(said.contains("a key in Chatty's protected memory was changed"), "{said}");
}

#[test]
fn a_terminal_that_takes_no_more_text_cannot_keep_chatty_running() {
    if is_child() {
        std::thread::spawn(|| loop {
            eprintln!("more than fits, as nobody reads it");
        });
        std::thread::sleep(Duration::from_millis(300));
        tamper(Finding::SecretModified);
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "integrity::tests::a_terminal_that_takes_no_more_text_cannot_keep_chatty_running", "--nocapture"])
        .env(CHILD, "1")
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let unread = child.stderr.take();
    assert_eq!(child.wait().unwrap().code(), Some(TAMPER_EXIT));
    drop(unread);
}

#[test]
fn known_tools_are_recognised_by_their_program_files() {
    assert_eq!(known_tool("cheatengine-x86_64.exe"), Some("Cheat Engine"));
    assert_eq!(known_tool(r"C:\Tools\x64dbg\release\x64\X64DBG.EXE"), Some("x64dbg"));
    assert_eq!(known_tool("/usr/bin/gdb"), Some("GDB"));
    assert_eq!(known_tool("frida-server"), Some("Frida"));
    assert_eq!(known_tool("chatty"), None);
    assert_eq!(known_tool("gdbus"), None); // whole names only
    assert_eq!(known_tool("scylla_x64.exe"), Some("Scylla"));
    assert_eq!(known_tool("/usr/bin/scylla"), None); // the ScyllaDB database
    assert_eq!(known_tool("r2"), None); // many tools; radare2's own program is "radare2"
    let extra = vec!["mytool".to_owned()];
    assert_eq!(tool_named(r"D:\x\MyTool.exe", &extra).as_deref(), Some("mytool"));
    assert_eq!(tool_named("other", &extra), None);
}

/// Stands in for a memory tool in `with_a_tool_running`.
#[test]
fn stand_in_for_a_tool() {
    if std::env::var_os("CHATTY_STAND_IN").is_some() {
        std::thread::sleep(Duration::from_secs(20));
    }
}

/// Run test `name` again in a child process while a known tool runs.
fn with_a_tool_running(name: &str) -> (Option<i32>, String) {
    // A copy of this program under a tool's name, idling. The name is unique
    // and listed only for the child (CHATTY_EXTRA_KNOWN_TOOLS), so no other
    // Chatty running now reacts to it.
    static NUMBER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let dir = tempfile::tempdir().unwrap();
    let tool_name = format!("cttool{}{}", std::process::id() % 100_000, NUMBER.fetch_add(1, Ordering::SeqCst));
    let tool = dir.path().join(format!("{tool_name}{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(std::env::current_exe().unwrap(), &tool).unwrap();
    let start = || {
        Command::new(&tool)
            .args(["--exact", "integrity::tests::stand_in_for_a_tool", "--test-threads=1"])
            .env("CHATTY_STAND_IN", "1")
            .stdout(std::process::Stdio::null())
            .spawn()
    };
    // A child that another test starts meanwhile has the copy open for writing for a moment, and then it cannot run.
    let mut tries = 0;
    let mut stand_in = loop {
        match start() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            started => break started.unwrap(),
        }
    };
    std::thread::sleep(Duration::from_millis(300));
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("integrity::tests::{name}"), "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .env(EXTRA_TOOLS, &tool_name)
        .env_remove(ALLOW_DEBUGGING)
        .output()
        .unwrap();
    let _ = stand_in.kill();
    let _ = stand_in.wait();
    (output.status.code(), String::from_utf8_lossy(&output.stderr).into_owned())
}

#[test]
fn a_running_known_tool_stops_chatty_where_no_screen_can_lock() {
    const NAME: &str = "a_running_known_tool_stops_chatty_where_no_screen_can_lock";
    if is_child() {
        crate::hardening::harden_process();
        wait_for_the_watchdog();
    }
    let (code, said) = with_a_tool_running(NAME);
    assert_eq!(code, Some(TAMPER_EXIT), "{said}");
}

#[test]
fn a_running_known_tool_locks_the_screen_and_the_keys_stay_locked() {
    const NAME: &str = "a_running_known_tool_locks_the_screen_and_the_keys_stay_locked";
    if is_child() {
        crate::hardening::require_watchdog();
        let (tell, locked) = std::sync::mpsc::channel();
        let hook = on_lock(move |findings| tell.send(findings.to_string()).is_ok());
        crate::hardening::harden_process();
        // At the first look, and again at the next: it is still there.
        for _ in 0..2 {
            let why = locked.recv_timeout(INTERVAL * 3).unwrap();
            assert!(why.contains("cttool") && why.contains("is running on this computer"), "{why}");
        }
        let refused = crate::hardening::refuse_debugger().unwrap_err();
        assert!(refused.contains("until you close it"), "{refused}");
        eprintln!("locked, and went on");
        drop(hook); // the chat window is gone: now it stops
        wait_for_the_watchdog();
    }
    let (code, said) = with_a_tool_running(NAME);
    assert!(said.contains("locked, and went on"), "{said}");
    assert_eq!(code, Some(TAMPER_EXIT), "{said}");
}

#[test]
fn each_finding_has_its_strength() {
    let text = String::new;
    for finding in [
        Finding::Debugger(text()),
        Finding::CodeModified(text()),
        Finding::ForeignCode(text()),
        Finding::SecretModified,
        Finding::ForeignAccess(text()),
        Finding::Hardware(text()),
        Finding::WatchedFromStart,
        Finding::WatchdogStopped,
    ] {
        assert_eq!(finding.strength(), Strength::Stop, "{finding:?}");
    }
    let (lock, notify) = (Finding::Interference(text()), Finding::NewDevice(text()));
    assert_eq!((lock.strength(), notify.strength()), (Strength::Lock, Strength::Notify));
    assert_eq!(Finding::ToolName(text()).strength(), Strength::Notify);
    // The strongest counts, and what is weaker is left out of the reasons for it.
    let both = Findings::new(vec![notify.clone(), lock.clone()]).unwrap();
    assert_eq!(both.strength(), Strength::Lock);
    assert_eq!(both.at_least(Strength::Lock), Some(lock.into()));
    assert_eq!(Findings::from(notify).at_least(Strength::Lock), None);
}

#[test]
fn a_weak_finding_is_told_and_chatty_goes_on() {
    if is_child() {
        let keyboard = Findings::from(Finding::NewDevice("a new keyboard\u{1b}[2J".into()));
        respond::respond(&keyboard);
        let told = take_notices();
        assert!(told.len() == 1 && told[0].starts_with("a new keyboard") && !told[0].contains('\u{1b}'), "{told:?}");
        assert!(take_notices().is_empty());
        respond::respond(&keyboard); // another one of the same kind
        assert_eq!(take_notices().len(), 1);
        // A program is found again at each look, but told once.
        for expected in [1, 0] {
            respond::respond(&Finding::ToolName("GDB (gdb, process 1)".into()).into());
            assert_eq!(take_notices().len(), expected);
        }
        return;
    }
    assert!(in_child("a_weak_finding_is_told_and_chatty_goes_on").success());
}

#[test]
fn nothing_but_a_debugger_is_a_reason_to_erase_and_only_if_you_chose_it() {
    if is_child() {
        let debugger = Findings::from(Finding::Debugger("process 1".into()));
        assert_eq!(respond::to_erase(&debugger), None, "off until you turn it on");
        let home = std::path::PathBuf::from("/no/such/home");
        erase_on_debugger(Some(home.clone()));
        let text = || "GDB (gdb, process 1)".to_owned();
        let others = vec![
            Finding::ToolName(text()),
            Finding::Interference(text()),
            Finding::ForeignAccess(text()),
            Finding::CodeModified(text()),
            Finding::ForeignCode(text()),
            Finding::Hardware(text()),
            Finding::NewDevice(text()),
            Finding::SecretModified,
            Finding::WatchedFromStart,
            Finding::Blinded(text()),
            Finding::WatchdogStopped,
        ];
        for other in &others {
            assert_eq!(respond::to_erase(&other.clone().into()), None, "{other}");
        }
        assert_eq!(respond::to_erase(&Findings::new(others).unwrap()), None, "nor all of them together");
        assert_eq!(respond::to_erase(&debugger), Some(home));
        erase_on_debugger(None);
        assert_eq!(respond::to_erase(&debugger), None);
        return;
    }
    assert!(in_child("nothing_but_a_debugger_is_a_reason_to_erase_and_only_if_you_chose_it").success());
}

#[test]
fn a_strong_finding_stops_chatty_even_where_the_screen_can_lock() {
    if is_child() {
        let _hook = on_lock(|_| {
            eprintln!("asked to lock");
            true
        });
        respond::respond(&Findings::new(vec![Finding::Interference("GDB".into()), Finding::Debugger("GDB".into())]).unwrap());
        std::process::exit(1);
    }
    let (status, said) = in_child_heard("a_strong_finding_stops_chatty_even_where_the_screen_can_lock");
    assert_eq!(status.code(), Some(TAMPER_EXIT), "{said}");
    assert!(said.contains("2 signs of tampering") && !said.contains("asked to lock"), "{said}");
}

#[test]
fn a_screen_that_does_not_lock_stops_chatty() {
    if is_child() {
        let _hook = on_lock(|_| loop {
            std::thread::park(); // it hangs
        });
        respond::respond(&Finding::Interference("GDB".into()).into());
        std::process::exit(1);
    }
    let (status, said) = in_child_heard("a_screen_that_does_not_lock_stops_chatty");
    assert_eq!(status.code(), Some(TAMPER_EXIT), "{said}");
}

/// A store that opens with the passphrase "passphrase".
fn a_store(dir: &std::path::Path) -> crate::keystore::KeyStore {
    let store = crate::keystore::KeyStore::new(dir.join("home"));
    store.create("me", b"passphrase").unwrap();
    crate::keystore::KeyStore::new(dir.join("home"))
}

#[test]
fn keys_stay_locked_without_a_watchdog() {
    if is_child() {
        let dir = tempfile::tempdir().unwrap();
        let store = a_store(dir.path());
        assert!(store.unlock(b"passphrase").is_ok(), "a program that uses the library has no watchdog, and needs none");
        crate::hardening::require_watchdog();
        let refused = store.unlock(b"passphrase").map(drop).unwrap_err().to_string();
        assert!(refused.contains("watchdog") && refused.contains("not started"), "{refused}");
        crate::hardening::harden_process();
        assert!(store.unlock(b"passphrase").is_ok());
        return;
    }
    assert!(in_child("keys_stay_locked_without_a_watchdog").success());
}

/// The watchdog that halts is found by the clock, however seldom somebody asks.
#[test]
fn a_watchdog_that_stops_looking_stops_chatty() {
    if is_child() {
        let unseen = heartbeat::Unseen::new();
        let mut now = Duration::ZERO;
        let mut ask = |after: u64| {
            now += Duration::from_secs(after);
            unseen.ask(now)
        };
        for _ in 0..100 {
            heartbeat::judge(ask(1));
            unseen.looked();
        }
        // Halted as a whole (Ctrl-Z, asleep), Chatty was not without its watchdog.
        assert!(ask(3600) < Duration::from_secs(10));
        unseen.looked();
        // Several may ask, and time counts once.
        assert_eq!((ask(4), ask(0), ask(4)), (Duration::from_secs(4), Duration::from_secs(4), Duration::from_secs(8)));
        unseen.looked();
        eprintln!("it was left alone while it looked");
        (0..29).for_each(|_| heartbeat::judge(ask(1)));
        eprintln!("and for a while after");
        heartbeat::judge(ask(1));
        std::process::exit(1);
    }
    let (status, said) = in_child_heard("a_watchdog_that_stops_looking_stops_chatty");
    assert_eq!(status.code(), Some(TAMPER_EXIT), "{said}");
    assert!(said.contains("and for a while after") && said.contains("was halted"), "{said}");
}

/// Halted again and again, each time for less than half a minute, it isn't looking either.
#[test]
fn waits_for_the_watchdog_count_together() {
    const STOPPED: Duration = Duration::from_secs(30);
    struct Clock(heartbeat::Unseen, Duration);
    impl Clock {
        /// For so many seconds somebody asks each second, and then the watchdog looks. Whether that is taken for stopped.
        fn wait(&mut self, seconds: u64) -> bool {
            let longest = (0..seconds).map(|_| self.ask(Duration::from_secs(1))).max().unwrap_or_default();
            self.0.looked();
            longest >= STOPPED
        }
        fn ask(&mut self, after: Duration) -> Duration {
            self.1 += after;
            self.0.ask(self.1)
        }
        fn on_time(&mut self, minutes: u64) {
            assert!((0..minutes * 30).all(|_| !self.wait(2)));
        }
    }
    let clock = || Clock(heartbeat::Unseen::new(), Duration::ZERO);

    let mut again = clock();
    let after = (1..100).find(|_| again.wait(28) || again.wait(2));
    assert_eq!(after, Some(3));
    // One look on time after each doesn't make up for it, and nor does a minute of them.
    let mut again = clock();
    let after = (1..100).find(|_| {
        let stopped = again.wait(28);
        again.on_time(if stopped { 0 } else { 1 });
        stopped
    });
    assert_eq!(after, Some(4));

    // A computer that is busy for a moment, every quarter of an hour. Or a little slow all day.
    let mut busy = clock();
    for _ in 0..100 {
        assert!(!busy.wait(28) && !busy.wait(20));
        busy.on_time(15);
    }
    assert!((0..10_000).all(|_| !busy.wait(5)));
    // One that goes to sleep all the time: between two questions nobody could look.
    let mut asleep = clock();
    for _ in 0..1000 {
        assert!(asleep.ask(Duration::from_secs(600)) < STOPPED);
        assert!(!asleep.wait(3));
    }
}

#[cfg(windows)]
mod windows_only {
    use super::*;
    use crate::integrity::windows;

    /// Opens the process in CHATTY_HOLD with memory access and keeps it open,
    /// for `a_handle_to_chatty_is_found_with_its_holder`.
    #[test]
    #[allow(unsafe_code)]
    fn hold_a_handle() {
        let Ok(target) = std::env::var("CHATTY_HOLD") else { return };
        // SAFETY: a plain open; the handle stays open until this process ends.
        let handle = unsafe { crate::winapi::OpenProcess(crate::winapi::PROCESS_VM_READ, 0, target.parse().unwrap()) };
        assert!(!handle.is_null());
        println!("holding");
        std::thread::sleep(Duration::from_secs(30));
    }

    #[test]
    fn a_handle_to_chatty_is_found_with_its_holder() {
        use std::io::BufRead;
        if !is_child() {
            // In a fresh process: this one may be hardened by another test, and
            // then the helper could not open it.
            assert!(in_child("windows_only::a_handle_to_chatty_is_found_with_its_holder").success());
            return;
        }
        let mut helper = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "integrity::tests::windows_only::hold_a_handle", "--nocapture", "--test-threads=1"])
            .env("CHATTY_HOLD", std::process::id().to_string())
            .env_remove(CHILD)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(helper.stdout.take().unwrap());
        // The test runner may have begun a line ("test … ... ") before ours.
        let mut line = String::new();
        while !line.trim_end().ends_with("holding") {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "the helper ended");
        }
        let holders = windows::memory_handle_holders();
        let found = windows::foreign_handles(&Default::default());
        let _ = helper.kill();
        let _ = helper.wait();
        assert!(holders.found.contains_key(&helper.id()), "{holders:?}");
        let ours = format!("(process {}) holds a handle", helper.id());
        assert!(found.iter().any(|f| f.contains(&ours)), "{found:?}");
    }

    #[test]
    #[allow(unsafe_code)]
    fn injected_code_stops_chatty() {
        if is_child() {
            use crate::winapi::*;
            // SAFETY: executable memory no file backs, as injected shellcode is.
            // Made before hardening: afterwards, Arbitrary Code Guard forbids it.
            let p = unsafe { VirtualAlloc(std::ptr::null_mut(), 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) };
            assert!(!p.is_null());
            crate::hardening::harden_process(); // the first check stops the process
            std::process::exit(1);
        }
        assert_eq!(in_child("windows_only::injected_code_stops_chatty").code(), Some(TAMPER_EXIT));
    }

    #[test]
    fn code_hashes_see_a_change() {
        let mut bytes = vec![7u8; 10_000];
        let (start, end) = (bytes.as_ptr() as u64, bytes.as_ptr() as u64 + bytes.len() as u64);
        let before = windows::hash_memory(start, end).unwrap();
        assert_eq!(windows::hash_memory(start, end), Some(before));
        bytes[5_000] = 8;
        assert_ne!(windows::hash_memory(start, end).unwrap(), before);
        // Not code of a loaded image: never compared (it may be a reused range).
        assert_eq!(windows::hash(start, end), None);
        assert!(!windows::modules().is_empty());
        assert!(!windows::baseline().unwrap().is_empty(), "no code regions found");
        assert!(windows::processes().iter().any(|(pid, _)| *pid == std::process::id()));
    }
}

#[cfg(target_os = "linux")]
mod linux_only {
    use super::*;
    use crate::integrity::linux::{foreign, parse_maps, tracer_pid};
    use std::io::{BufRead, Write};

    fn found_now() -> Vec<Finding> {
        check_now().map_or_else(|findings| findings.all().to_vec(), |()| Vec::new())
    }

    #[inline(never)]
    fn patched_later() -> u32 {
        std::hint::black_box(41) + 1
    }

    #[test]
    #[allow(unsafe_code)]
    fn patching_chattys_code_stops_it() {
        if is_child() {
            crate::hardening::harden_process();
            let page = 4096usize;
            let address = patched_later as fn() -> u32 as usize;
            let start = address & !(page - 1);
            // SAFETY: an inline hook, as malware writes one: make a page of our
            // own code writable and change a byte of a function nobody calls again.
            unsafe {
                assert_eq!(libc::mprotect(start as *mut libc::c_void, 2 * page, libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC), 0);
                *(address as *mut u8) ^= 0xff;
            }
            assert!(matches!(found_now()[..], [Finding::CodeModified(_)]), "{:?}", check_now());
            wait_for_the_watchdog();
        }
        assert_eq!(in_child("linux_only::patching_chattys_code_stops_it").code(), Some(TAMPER_EXIT));
    }

    #[test]
    #[allow(unsafe_code)]
    fn injected_code_stops_chatty() {
        if is_child() {
            crate::hardening::harden_process();
            // SAFETY: an anonymous executable mapping, as shellcode injection makes.
            let p = unsafe {
                libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ | libc::PROT_EXEC, libc::MAP_PRIVATE | libc::MAP_ANON, -1, 0)
            };
            assert_ne!(p, libc::MAP_FAILED);
            assert!(matches!(found_now()[..], [Finding::ForeignCode(_)]), "{:?}", check_now());
            wait_for_the_watchdog();
        }
        assert_eq!(in_child("linux_only::injected_code_stops_chatty").code(), Some(TAMPER_EXIT));
    }

    /// With no file to be had, nothing can be compared.
    #[test]
    #[allow(unsafe_code)]
    fn keys_stay_locked_if_the_watchdog_cannot_start() {
        if is_child() {
            let dir = tempfile::tempdir().unwrap();
            let store = a_store(dir.path());
            crate::hardening::require_watchdog();
            let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: getrlimit writes into, and setrlimit reads, a limit of ours.
            unsafe {
                assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
                let none = libc::rlimit { rlim_cur: 0, ..limit };
                assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &none), 0);
                crate::hardening::harden_process();
                assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
            }
            assert!(!watching());
            let refused = store.unlock(b"passphrase").map(drop).unwrap_err().to_string();
            // (by its number: musl has other words for it)
            let none_left = format!("(os error {})", libc::EMFILE);
            assert!(refused.contains(&none_left) && refused.contains("Your keys stay locked"), "{refused}");
            return;
        }
        assert!(in_child("linux_only::keys_stay_locked_if_the_watchdog_cannot_start").success());
    }

    /// Any program of yours can do that to Chatty (prlimit). It then sees nothing, and must not take that for all being well.
    #[test]
    #[allow(unsafe_code)]
    fn a_watchdog_that_may_open_no_files_stops_chatty() {
        if is_child() {
            crate::hardening::harden_process();
            assert_eq!(check_now(), Ok(()));
            let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: getrlimit writes into, and setrlimit reads, a limit of ours.
            unsafe {
                assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
                limit.rlim_cur = 0;
                assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
            }
            wait_for_the_watchdog();
        }
        let (status, said) = in_child_heard("linux_only::a_watchdog_that_may_open_no_files_stops_chatty");
        assert_eq!(status.code(), Some(TAMPER_EXIT), "{said}");
        assert!(said.contains("another program lowered how many files") && said.contains("cannot be read"), "{said}");
    }

    /// Whoever starts Chatty can put something else where it looks.
    #[test]
    fn a_false_proc_stops_chatty() {
        const NAME: &str = "linux_only::a_false_proc_stops_chatty";
        if is_child() {
            crate::hardening::harden_process();
            wait_for_the_watchdog();
        }
        let test = format!("exec \"$0\" --exact integrity::tests::{NAME} --nocapture --test-threads=1");
        let started = |how: &[&str], before: &str| {
            let script = format!("{before} {test}");
            let mut command = Command::new("unshare");
            command.args(how).args(["sh", "-ec", &script]).arg(std::env::current_exe().unwrap());
            command.env(CHILD, "1").env_remove(ALLOW_DEBUGGING).output().unwrap()
        };
        if !Command::new("unshare").args(["-rm", "true"]).status().is_ok_and(|status| status.success()) {
            eprintln!("skipped: this system does not let everyone make namespaces");
            return;
        }
        for (how, before, why) in [
            (&["-rm"][..], "mount --bind /etc/passwd /proc/$$/status;", "something else is in its place"),
            (&["-r", "--pid", "--fork"], "", "/proc shows other programs"),
        ] {
            let output = started(how, before);
            let said = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(TAMPER_EXIT), "{said}");
            assert!(said.contains(why), "{said}");
        }
    }

    /// Where a debugger may attach to a closed process (as root), it can halt the watchdog itself.
    #[test]
    #[allow(unsafe_code)]
    fn a_debugger_that_halts_the_watchdog_stops_chatty() {
        const NAME: &str = "linux_only::a_debugger_that_halts_the_watchdog_stops_chatty";
        if is_child() {
            crate::hardening::harden_process();
            println!("ready");
            std::thread::sleep(Duration::from_secs(25));
            std::process::exit(1);
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("integrity::tests::{NAME}"), "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env_remove(ALLOW_DEBUGGING)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.trim_end().ends_with("ready") {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "the child ended");
        }
        let look = || {
            std::fs::read_dir(format!("/proc/{}/task", child.id())).unwrap().flatten().find_map(|thread| {
                let name = std::fs::read_to_string(thread.path().join("comm")).ok()?;
                (name.trim() == "chatty-watchdog").then(|| thread.file_name().to_str().unwrap().parse::<libc::pid_t>().unwrap())
            })
        };
        // (A thread takes its name only once it runs.)
        let watchdog = (0..100).find_map(|_| {
            look().or_else(|| {
                std::thread::sleep(Duration::from_millis(50));
                None
            })
        });
        let thread = watchdog.expect("no watchdog thread");
        let mut status = 0;
        // SAFETY: attaches to a thread of our own child, halts it, and waits for it to end.
        unsafe {
            if libc::ptrace(libc::PTRACE_SEIZE, thread, 0usize, 0usize) != 0 {
                eprintln!("skipped: no ptrace on a closed process here");
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
            assert_eq!(libc::ptrace(libc::PTRACE_INTERRUPT, thread, 0usize, 0usize), 0);
            while libc::waitpid(thread, &mut status, libc::__WALL) == thread && libc::WIFSTOPPED(status) {}
        }
        let output = child.wait_with_output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(TAMPER_EXIT), "{said}");
        assert!(said.contains("a debugger is attached to Chatty"), "{said}");
    }

    #[test]
    fn a_changed_key_stops_chatty_within_seconds() {
        if is_child() {
            crate::hardening::harden_process();
            let secret = crate::locked::Locked::<32>::from_bytes(&[9; 32]);
            secret.tamper_for_test(); // never used again: only the watchdog can notice
            wait_for_the_watchdog();
        }
        assert_eq!(in_child("linux_only::a_changed_key_stops_chatty_within_seconds").code(), Some(TAMPER_EXIT));
    }

    #[test]
    fn a_debugger_stops_chatty() {
        if is_child() {
            // Traced from the start by the parent (below), as `gdb chatty` would.
            crate::hardening::harden_process();
            wait_for_the_watchdog();
        }
        // SAFETY: fork + PTRACE_TRACEME + exec, then let the tracee run.
        #[allow(unsafe_code)]
        unsafe {
            let exe = std::ffi::CString::new(std::env::current_exe().unwrap().into_os_string().into_encoded_bytes()).unwrap();
            let args: Vec<std::ffi::CString> = [
                exe.to_str().unwrap(),
                "--exact",
                "integrity::tests::linux_only::a_debugger_stops_chatty",
                "--nocapture",
                "--test-threads=1",
            ]
            .iter()
            .map(|a| std::ffi::CString::new(*a).unwrap())
            .collect();
            let mut argv: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
            argv.push(std::ptr::null());
            let env = std::ffi::CString::new(format!("{CHILD}=1")).unwrap();
            let envp = [env.as_ptr(), std::ptr::null()];
            let pid = libc::fork();
            if pid == 0 {
                libc::ptrace(libc::PTRACE_TRACEME, 0, 0usize, 0usize);
                libc::execve(exe.as_ptr(), argv.as_ptr(), envp.as_ptr());
                libc::_exit(127);
            }
            let mut status = 0;
            loop {
                libc::waitpid(pid, &mut status, 0);
                if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    break;
                }
                // Stopped (exec, signals): pass any signal on and keep it running.
                let signal = libc::WSTOPSIG(status);
                let pass = if signal == libc::SIGTRAP { 0 } else { signal };
                libc::ptrace(libc::PTRACE_CONT, pid, 0usize, pass as usize);
            }
            assert!(libc::WIFEXITED(status), "status {status:#x}");
            assert_eq!(libc::WEXITSTATUS(status), TAMPER_EXIT);
        }
    }

    #[test]
    fn debugging_on_purpose_is_allowed_only_in_a_build_for_it() {
        if is_child() {
            crate::hardening::harden_process();
            assert_eq!(allow_debugging(), cfg!(feature = "debugging"));
            return;
        }
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "integrity::tests::linux_only::debugging_on_purpose_is_allowed_only_in_a_build_for_it", "--nocapture"])
            .env(CHILD, "1")
            .env(ALLOW_DEBUGGING, "1")
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[inline(never)]
    fn patched_early() -> u32 {
        std::hint::black_box(6) * 7
    }

    #[test]
    #[allow(unsafe_code)]
    fn code_patched_before_the_watch_began_stops_chatty() {
        if is_child() {
            let page = 4096usize;
            let address = patched_early as fn() -> u32 as usize;
            // SAFETY: a hook put in before Chatty starts watching, as an injected
            // library's constructor would; the hash taken then includes it, the
            // comparison with the file on disk does not.
            unsafe {
                assert_eq!(
                    libc::mprotect(
                        (address & !(page - 1)) as *mut libc::c_void,
                        2 * page,
                        libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC
                    ),
                    0
                );
                *(address as *mut u8) ^= 0xff;
            }
            crate::hardening::harden_process(); // the first check stops the process
            std::process::exit(1);
        }
        assert_eq!(in_child("linux_only::code_patched_before_the_watch_began_stops_chatty").code(), Some(TAMPER_EXIT));
    }

    /// Change a byte of `function`, and put it back if `back`, as a debugger's breakpoint does.
    #[allow(unsafe_code)]
    fn hook(function: fn() -> u32, back: bool) {
        let address = function as usize;
        let start = (address & !4095) as *mut libc::c_void;
        // SAFETY: the pages are our own code, stay executable, and nobody calls `function` meanwhile or again.
        unsafe {
            assert_eq!(libc::mprotect(start, 8192, libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC), 0);
            *(address as *mut u8) ^= 0xff;
            if back {
                *(address as *mut u8) ^= 0xff;
            }
            assert_eq!(libc::mprotect(start, 8192, libc::PROT_READ | libc::PROT_EXEC), 0);
        }
    }

    /// The locked program: nobody but root can read its file, and Linux closes
    /// the process from its first instruction, to files of its own too.
    #[test]
    fn a_program_that_cannot_be_read_is_watched_all_the_same() {
        const NAME: &str = "linux_only::a_program_that_cannot_be_read_is_watched_all_the_same";
        if is_child() {
            let refused = |file: &str| std::fs::File::open(file).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
            assert!(refused("/proc/self/exe") && refused("/proc/self/mem"), "this is no test of a closed program");
            let role = std::env::var(CHILD).unwrap();
            match role.as_str() {
                "changed before" => hook(patched_early, false),
                "changed before, and back" => hook(patched_early, true),
                _ => {}
            }
            crate::hardening::harden_process(); // stops the process if it was changed before
            if role == "without its hashes" {
                assert!(heartbeat::working().unwrap_err().contains("chatty guard lock"));
                return;
            }
            assert_eq!(heartbeat::working(), Ok(()));
            assert_eq!(found_now(), []);
            // A child would hold a copy of an open memory file until it is another program, and pass for a spy.
            let open = std::fs::read_dir("/proc/self/fd").unwrap().filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok());
            assert!(!open.into_iter().any(|file| file.ends_with("mem")), "Chatty holds its own memory open");
            assert!(refused("/proc/self/mem"), "the process was opened");
            if role == "changed later" {
                hook(patched_later, false);
                wait_for_the_watchdog();
            }
            return;
        }
        let Some(installed) = linux::tests::Installed::new() else { return println!("skipped: it needs root") };
        for (role, code) in [
            ("unchanged", Some(0)),
            ("changed before", Some(TAMPER_EXIT)),
            ("changed before, and back", Some(TAMPER_EXIT)),
            ("changed later", Some(TAMPER_EXIT)),
            ("without its hashes", Some(0)),
        ] {
            if role == "without its hashes" {
                assert!(linux::tests::as_root("rm".as_ref()).unwrap().arg(installed.0.join("chatty.sums")).status().unwrap().success());
            }
            let output =
                installed.command(&format!("integrity::tests::{NAME}")).env(CHILD, role).env_remove(ALLOW_DEBUGGING).output().unwrap();
            assert_eq!(output.status.code(), code, "{role}: {}", String::from_utf8_lossy(&output.stderr));
        }
    }

    /// Code that is still there but can't be read any more is not taken for unchanged.
    #[test]
    #[allow(unsafe_code)]
    fn code_hidden_from_the_watchdog_stops_chatty() {
        if is_child() {
            crate::hardening::harden_process();
            let start = (patched_later as fn() -> u32 as usize & !4095) as *mut libc::c_void;
            // SAFETY: a page of our own code, which stays executable.
            assert_eq!(unsafe { libc::mprotect(start, 4096, libc::PROT_EXEC) }, 0);
            assert!(matches!(&found_now()[..], [Finding::CodeModified(what)] if what.contains("no longer be read")), "{:?}", found_now());
            wait_for_the_watchdog();
        }
        assert_eq!(in_child("linux_only::code_hidden_from_the_watchdog_stops_chatty").code(), Some(TAMPER_EXIT));
    }

    /// Two pieces of executable memory that no file backs, as shellcode
    /// injection makes, with a page between them that keeps them apart.
    #[allow(unsafe_code)]
    fn inject_code_twice() {
        // SAFETY: a new anonymous mapping that nothing uses, and a change to its middle page.
        unsafe {
            let p =
                libc::mmap(std::ptr::null_mut(), 3 * 4096, libc::PROT_READ | libc::PROT_EXEC, libc::MAP_PRIVATE | libc::MAP_ANON, -1, 0);
            assert_ne!(p, libc::MAP_FAILED);
            assert_eq!(libc::mprotect(p.byte_add(4096), 4096, libc::PROT_NONE), 0);
        }
    }

    #[test]
    fn findings_at_once_are_all_reported() {
        if is_child() {
            // Both are there before the watch begins, so that one look sees both.
            let secret = crate::locked::Locked::<32>::from_bytes(&[9; 32]);
            secret.tamper_for_test();
            inject_code_twice();
            crate::hardening::harden_process(); // the first check stops the process
            std::process::exit(1);
        }
        let (status, said) = in_child_heard("linux_only::findings_at_once_are_all_reported");
        assert_eq!(status.code(), Some(TAMPER_EXIT), "{said}");
        assert!(said.contains("3 signs of tampering"), "{said}");
        assert!(
            said.contains("  - foreign code appeared") && said.contains("  - a key in Chatty's protected memory was changed"),
            "{said}"
        );
    }

    /// A debugger on a thread that is not the main one. `test` runs in a child,
    /// which prints the thread's id, waits for a line, then starts the watch.
    /// With `halt`, the debugger also stops the thread, and never lets it go on.
    #[allow(unsafe_code)]
    fn debug_one_thread(test: &str, halt: bool) -> (Option<i32>, String) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("integrity::tests::linux_only::{test}"), "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env_remove(ALLOW_DEBUGGING)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        // The test runner may have begun a line ("test … ... ") before ours.
        let mut line = String::new();
        let thread: libc::pid_t = loop {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "the child ended");
            if let Some((_, id)) = line.split_once("thread ") {
                if let Ok(id) = id.trim().parse() {
                    break id;
                }
            }
        };
        let mut status = 0;
        // SAFETY: attaches to a thread of our own child, and waits for it.
        unsafe {
            assert_eq!(libc::ptrace(libc::PTRACE_SEIZE, thread, 0usize, 0usize), 0, "{}", std::io::Error::last_os_error());
            if halt {
                assert_eq!(libc::ptrace(libc::PTRACE_INTERRUPT, thread, 0usize, 0usize), 0);
                assert_eq!(libc::waitpid(thread, &mut status, libc::__WALL), thread);
                assert!(libc::WIFSTOPPED(status));
            }
            child.stdin.take().unwrap().write_all(b"go\n").unwrap();
            // The process has not ended for its parent until its debugger has seen each thread end.
            while libc::waitpid(thread, &mut status, libc::__WALL) == thread && libc::WIFSTOPPED(status) {}
        }
        let output = child.wait_with_output().unwrap();
        (output.status.code(), String::from_utf8_lossy(&output.stderr).into_owned())
    }

    /// The child's part of `debug_one_thread`: `work` is what the other thread
    /// does, given what to call once it is at it.
    fn be_debugged(work: impl FnOnce(&dyn Fn()) + Send + 'static) -> ! {
        std::thread::spawn(move || {
            work(&|| {
                println!("thread {}", std::fs::read_link("/proc/thread-self").unwrap().file_name().unwrap().to_str().unwrap());
            });
        });
        std::io::stdin().read_line(&mut String::new()).unwrap();
        let main = std::fs::read_to_string("/proc/self/status").unwrap();
        assert_eq!(tracer_pid(&main), None, "the main thread is not the one debugged");
        crate::hardening::harden_process(); // the first check stops the process
        std::process::exit(1)
    }

    #[test]
    fn a_debugger_on_any_thread_stops_chatty() {
        const NAME: &str = "a_debugger_on_any_thread_stops_chatty";
        if is_child() {
            be_debugged(|ready| {
                ready();
                std::thread::sleep(Duration::from_secs(60));
            });
        }
        let (code, said) = debug_one_thread(NAME, false);
        assert_eq!(code, Some(TAMPER_EXIT), "{said}");
        assert!(said.contains("a debugger is attached to Chatty (process "), "{said}");
    }

    #[test]
    fn a_debugger_that_halts_a_thread_using_a_key_cannot_keep_chatty_running() {
        const NAME: &str = "a_debugger_that_halts_a_thread_using_a_key_cannot_keep_chatty_running";
        if is_child() {
            be_debugged(|ready| {
                // The check of the keys waits for this one, which is in use for as long as the debugger likes.
                crate::locked::Locked::<32>::from_bytes(&[9; 32]).with(|_| {
                    ready();
                    std::thread::sleep(Duration::from_secs(60));
                });
            });
        }
        let (code, said) = debug_one_thread(NAME, true);
        assert_eq!(code, Some(TAMPER_EXIT), "{said}");
        assert!(said.contains("a debugger is attached to Chatty"), "{said}");
    }

    #[test]
    fn a_process_holding_chattys_memory_stops_it() {
        if is_child() {
            println!("ready");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap(); // the parent has our memory open now
            crate::hardening::harden_process(); // the first check stops the process
            std::process::exit(1);
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "integrity::tests::linux_only::a_process_holding_chattys_memory_stops_it", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .env_remove(ALLOW_DEBUGGING)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        // The test runner may have begun a line ("test … ... ") before ours.
        let mut line = String::new();
        while !line.trim_end().ends_with("ready") {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0);
        }
        // A parent may open its child's memory (even under Yama's ptrace_scope=1).
        let memory = std::fs::File::open(format!("/proc/{}/mem", child.id())).unwrap();
        child.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let status = child.wait().unwrap();
        drop(memory);
        assert_eq!(status.code(), Some(TAMPER_EXIT));
    }

    #[test]
    fn maps_are_read_and_judged() {
        let maps = "\
55d0c0a00000-55d0c0a20000 r--p 00000000 fd:01 1311 /home/me/.local/bin/chatty
55d0c0a20000-55d0c0b00000 r-xp 00020000 fd:01 1311 /home/me/.local/bin/chatty
7f00aa000000-7f00aa100000 r-xp 00028000 fd:01 2222 /usr/lib/x86_64-linux-gnu/libc.so.6
7f00ab000000-7f00ab001000 r-xp 00000000 fd:01 3333 /usr/lib/x86_64-linux-gnu/libnss_files.so.2
7f00ac000000-7f00ac001000 rwxp 00000000 00:00 0 
7f00ad000000-7f00ad001000 r-xp 00000000 00:01 4444 /memfd:x (deleted)
7f00ae000000-7f00ae001000 r-xp 00000000 fd:01 5555 /tmp/evil.so
7fff00000000-7fff00002000 r-xp 00000000 00:00 0 [vdso]
7fff00010000-7fff00011000 r-xp 00000000 00:00 0 [uprobes]
7fff00020000-7fff00021000 r-xp 00000000 00:00 0 [sigpage]
ffff0000-ffff1000 r-xp 00000000 00:00 0 [vectors]
";
        let m = parse_maps(maps);
        assert_eq!(m.len(), 11);
        assert_eq!(
            (m[1].start, m[1].end, m[1].inode, m[1].path.as_str()),
            (0x55d0c0a20000, 0x55d0c0b00000, 1311, "/home/me/.local/bin/chatty")
        );
        assert_eq!(m[4].path, "");
        let known = [CodeRegion { start: m[1].start, end: m[1].end, inode: 1311, name: "chatty".into(), hash: [0; 32], pristine: true }];
        let verdicts: Vec<bool> = m.iter().map(|m| foreign(m, &known).is_some()).collect();
        // data; chatty (known); libc and a late NSS module (system); anonymous rwx;
        // memfd; /tmp library; vdso; uprobes; 32-bit ARM's two
        assert_eq!(verdicts, [false, false, false, false, true, true, true, false, true, false, false]);
        // A known region split by mprotect is still known (and its hash checked).
        let mut part = m[1].clone();
        part.start += 0x1000;
        assert!(foreign(&part, &known).is_none());
    }

    #[test]
    fn a_tracer_is_found_in_status() {
        assert_eq!(tracer_pid("Name:\tchatty\nTracerPid:\t0\n"), None);
        assert_eq!(tracer_pid("Name:\tchatty\nTracerPid:\t4242\nUid:\t1000\n"), Some(4242));
    }
}

#[test]
fn startup_risks_name_preloaded_code() {
    if is_child() {
        let risks = startup_risks();
        if cfg!(unix) && !cfg!(target_os = "macos") {
            assert!(risks.iter().any(|r| r.contains("LD_PRELOAD") && r.contains("/nonexistent/x.so")), "{risks:?}");
        }
        return;
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "integrity::tests::startup_risks_name_preloaded_code", "--nocapture"])
        .env(CHILD, "1")
        .env("LD_PRELOAD", "/nonexistent/x.so") // the loader warns and goes on
        .status()
        .unwrap();
    assert!(status.success());
}
