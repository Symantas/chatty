// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Each test runs in a process of its own (`alone`), as nobody gets out of a sandbox again.

use super::super::{enter, limits_files, overstepped, state, watch, Allowed, Part, State};
use super::{close_others, only_our_filters};
use crate::integrity::proc;
use std::ffi::CString;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::mpsc::channel;
use std::sync::Arc;

const CHILD: &str = "CHATTY_SANDBOX_CHILD";
const LIMITED: [Part; 3] = [Part::KeyHolder, Part::Network, Part::Files];

/// Run the test `name` again in a process of its own, where [`task`] is `task`.
fn alone(name: &str, task: &str) -> Output {
    let mut child = Command::new(std::env::current_exe().unwrap());
    child.args(["--exact", &format!("sandbox::linux::tests::{name}"), "--nocapture", "--test-threads=1"]);
    child.env(CHILD, task).env("CHATTY_NO_KEYRING", "1").output().unwrap()
}

fn task() -> Option<String> {
    std::env::var(CHILD).ok()
}

fn text(output: &Output) -> String {
    format!("{:?}\n{}{}", output.status, String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

/// Run the test `name` alone, and expect it to pass there.
fn passes_alone(name: &str) {
    let output = alone(name, "all");
    assert!(output.status.success(), "{}", text(&output));
}

/// A Chatty home and a folder for received files. Beside them: what is none of Chatty's.
struct Place {
    dir: tempfile::TempDir,
}

impl Place {
    fn new() -> Place {
        let dir = tempfile::tempdir().unwrap();
        for folder in ["home", "downloads", "elsewhere"] {
            std::fs::create_dir(dir.path().join(folder)).unwrap();
            std::fs::write(dir.path().join(folder).join("file"), "text").unwrap();
        }
        Place { dir }
    }

    fn of(&self, folder: &str) -> PathBuf {
        self.dir.path().join(folder)
    }

    fn enter(&self, part: Part) {
        enter(part, &Allowed { home: Some(self.of("home")), downloads: Some(self.of("downloads")) }).unwrap();
    }
}

fn part_of(name: &str) -> Part {
    [Part::Launcher, Part::KeyHolder, Part::Network, Part::Files].into_iter().find(|part| format!("{part:?}") == name).unwrap()
}

fn call(number: i64, arguments: &[u64]) -> i64 {
    let a = |n: usize| arguments.get(n).copied().unwrap_or(0);
    // SAFETY: each attempt below passes what its call takes: numbers, null, or memory that outlives it.
    unsafe { libc::syscall(number, a(0), a(1), a(2), a(3), a(4), a(5)) }
}

/// Things that hostile code would try, by name. Each does it after `ready` (which enters the sandbox).
fn attempts() -> Vec<(&'static str, fn(&dyn Fn()) -> i64)> {
    vec![
        ("a socket", |ready| {
            ready();
            call(libc::SYS_socket, &[libc::AF_INET as u64, libc::SOCK_STREAM as u64])
        }),
        ("a socket on this computer", |ready| {
            ready();
            call(libc::SYS_socket, &[libc::AF_UNIX as u64, libc::SOCK_STREAM as u64])
        }),
        ("a pair of sockets that sends to addresses", |ready| {
            let mut pair = [0i32; 2];
            ready();
            call(libc::SYS_socketpair, &[libc::AF_UNIX as u64, libc::SOCK_DGRAM as u64, 0, pair.as_mut_ptr() as u64])
        }),
        ("a connection", |ready| {
            let (one, _other) = UnixStream::pair().unwrap();
            let address = [0u8; 16];
            ready();
            call(libc::SYS_connect, &[one.as_raw_fd() as u64, address.as_ptr() as u64, 16])
        }),
        ("another program", |ready| {
            let program = c"/bin/true";
            let list = [program.as_ptr(), std::ptr::null()];
            ready();
            call(libc::SYS_execve, &[program.as_ptr() as u64, list.as_ptr() as u64, 0])
        }),
        ("another process", |ready| {
            ready();
            let child = call(libc::SYS_clone, &[libc::SIGCHLD as u64]);
            if child == 0 {
                // SAFETY: ends the child at once.
                unsafe { libc::_exit(0) }
            }
            child
        }),
        ("memory that runs", |ready| {
            ready();
            let how = (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u64;
            call(libc::SYS_mmap, &[0, 4096, (libc::PROT_READ | libc::PROT_EXEC) as u64, how, u64::MAX, 0])
        }),
        ("a signal to another process", |ready| {
            // SAFETY: only asks.
            let parent = unsafe { libc::getppid() };
            ready();
            call(libc::SYS_kill, &[parent as u64, 0])
        }),
        ("a signal to all", |ready| {
            ready();
            call(libc::SYS_kill, &[0, 0])
        }),
        ("another's memory", |ready| {
            // SAFETY: only asks.
            let parent = unsafe { libc::getppid() };
            ready();
            call(libc::SYS_process_vm_readv, &[parent as u64])
        }),
        ("another's limits", |ready| {
            // SAFETY: only asks.
            let parent = unsafe { libc::getppid() };
            let mut limit = [0u64; 2];
            ready();
            call(libc::SYS_prlimit64, &[parent as u64, libc::RLIMIT_NOFILE as u64, 0, limit.as_mut_ptr() as u64])
        }),
        ("a debugger", |ready| {
            ready();
            call(libc::SYS_ptrace, &[libc::PTRACE_TRACEME as u64])
        }),
        ("a program for the kernel to run on each packet", |ready| {
            let (one, _other) = UnixStream::pair().unwrap();
            let program = libc::sock_fprog { len: 0, filter: std::ptr::null_mut() };
            let (level, option) = (libc::SOL_SOCKET as u64, libc::SO_ATTACH_FILTER as u64);
            ready();
            call(libc::SYS_setsockopt, &[one.as_raw_fd() as u64, level, option, &program as *const _ as u64, 16])
        }),
        ("a connection by sending", |ready| {
            let (one, _other) = UnixStream::pair().unwrap();
            ready();
            call(libc::SYS_sendto, &[one.as_raw_fd() as u64, c"x".as_ptr() as u64, 1, libc::MSG_FASTOPEN as u64])
        }),
        ("a connection by a message", |ready| {
            let (one, _other) = UnixStream::pair().unwrap();
            // SAFETY: all zeros is a valid value of this plain struct.
            let empty: libc::msghdr = unsafe { std::mem::zeroed() };
            ready();
            call(libc::SYS_sendmsg, &[one.as_raw_fd() as u64, &empty as *const _ as u64, libc::MSG_FASTOPEN as u64])
        }),
        ("a ring", |ready| {
            let mut settings = [0u8; 256];
            ready();
            call(libc::SYS_io_uring_setup, &[1, settings.as_mut_ptr() as u64])
        }),
        ("typing into the terminal", |ready| {
            ready();
            call(libc::SYS_ioctl, &[0, 0x5412, c"x".as_ptr() as u64])
        }),
        ("typing into the terminal, with more bits", |ready| {
            ready();
            call(libc::SYS_ioctl, &[0, 1 << 32 | 0x5412, c"x".as_ptr() as u64])
        }),
        ("the console's own way to type", |ready| {
            ready();
            call(libc::SYS_ioctl, &[0, 0x541C, c"\x03".as_ptr() as u64])
        }),
        ("signals for others from a file", |ready| {
            // SAFETY: only asks.
            let parent = unsafe { libc::getppid() };
            ready();
            call(libc::SYS_fcntl, &[1, libc::F_SETOWN as u64, parent as u64])
        }),
        ("open memory", |ready| {
            ready();
            call(libc::SYS_prctl, &[libc::PR_SET_DUMPABLE as u64, 1])
        }),
        ("silence when it is caught", |ready| {
            // SAFETY: all zeros is a valid value of this plain struct.
            let action: libc::sigaction = unsafe { std::mem::zeroed() };
            ready();
            call(libc::SYS_rt_sigaction, &[libc::SIGSYS as u64, &action as *const _ as u64, 0, 8])
        }),
        ("a file's mode", |ready| {
            let place = Place::new();
            let path = CString::new(place.of("elsewhere").to_str().unwrap()).unwrap();
            ready();
            call(libc::SYS_fchmodat, &[libc::AT_FDCWD as u64, path.as_ptr() as u64, 0o777])
        }),
        ("whether it may open a file", |ready| {
            ready();
            call(libc::SYS_faccessat, &[libc::AT_FDCWD as u64, c"/etc/passwd".as_ptr() as u64, 4])
        }),
        ("a file's owner", |ready| {
            ready();
            call(libc::SYS_fchownat, &[libc::AT_FDCWD as u64, c"/tmp".as_ptr() as u64, u64::MAX, u64::MAX, 0])
        }),
        ("a file's times", |ready| {
            ready();
            call(libc::SYS_utimensat, &[libc::AT_FDCWD as u64, c"/tmp".as_ptr() as u64, 0, 0])
        }),
        ("a file's attributes", |ready| {
            ready();
            call(libc::SYS_getxattr, &[c"/tmp".as_ptr() as u64, c"user.x".as_ptr() as u64, 0, 0])
        }),
        ("a new namespace", |ready| {
            ready();
            call(libc::SYS_unshare, &[libc::CLONE_NEWUSER as u64])
        }),
        ("a mount", |ready| {
            ready();
            call(libc::SYS_mount, &[])
        }),
        ("the kernel's programs", |ready| {
            ready();
            call(libc::SYS_bpf, &[])
        }),
    ]
}

/// What the launcher needs all the same, or only fails with.
const FINE_FOR_THE_LAUNCHER: [&str; 17] = [
    "a program for the kernel to run on each packet",
    "a connection by sending",
    "a connection by a message",
    "a socket",
    "a socket on this computer",
    "a pair of sockets that sends to addresses",
    "a connection",
    "another program",
    "another process",
    "memory that runs",
    "a signal to another process",
    "a signal to all",
    "another's memory",
    "another's limits",
    "signals for others from a file",
    "open memory",
    "silence when it is caught",
];
const FAILS_FOR_THE_LAUNCHER: [&str; 3] = ["a ring", "a new namespace", "the kernel's programs"];
const FILES_OF_THE_LAUNCHER: [&str; 5] =
    ["a file's mode", "whether it may open a file", "a file's owner", "a file's times", "a file's attributes"];

#[test]
fn what_a_part_never_needs_ends_it() {
    if let Some(task) = task() {
        let (part, name) = task.split_once('/').unwrap();
        let place = Place::new();
        let ready = || {
            if part != "None" {
                place.enter(part_of(part));
            }
            println!("ready");
        };
        let attempt = attempts().into_iter().find(|(known, _)| *known == name).unwrap().1;
        let got = attempt(&ready);
        println!("it went on: {got}");
        return;
    }
    let attempts = attempts();
    let runs = std::thread::scope(|scope| {
        let runs: Vec<_> = [Part::Launcher, Part::KeyHolder, Part::Network, Part::Files]
            .into_iter()
            .map(|part| {
                let attempts = &attempts;
                scope.spawn(move || {
                    let run = |(name, _): &(&'static str, _)| {
                        (part, *name, alone("what_a_part_never_needs_ends_it", &format!("{part:?}/{name}")))
                    };
                    attempts.iter().map(run).collect::<Vec<_>>()
                })
            })
            .collect();
        runs.into_iter().flat_map(|run| run.join().unwrap()).collect::<Vec<_>>()
    });
    for (part, name, output) in runs {
        let said = text(&output);
        assert!(said.contains("ready"), "{part:?}, {name}: {said}");
        let known = |list: &[&str]| part == Part::Launcher && list.contains(&name);
        if known(&FINE_FOR_THE_LAUNCHER) || known(&FILES_OF_THE_LAUNCHER) {
            assert_ne!(output.status.signal(), Some(libc::SIGSYS), "{part:?}, {name}: {said}");
        } else if known(&FAILS_FOR_THE_LAUNCHER) {
            assert!(said.contains("it went on: -1"), "{part:?}, {name}: {said}");
        } else {
            assert_eq!(output.status.signal(), Some(libc::SIGSYS), "{part:?}, {name}: {said}");
            assert!(said.contains(&format!("error: {part} asked the system for something that it never needs (system call ")), "{said}");
            assert!(overstepped(part, libc::SIGSYS).unwrap().contains(&part.to_string()));
        }
    }
}

/// Without a sandbox most of these go through: so it is the sandbox that stops them.
#[test]
fn without_a_sandbox_they_go_on() {
    for name in
        ["a socket", "another process", "a file's mode", "a signal to another process", "whether it may open a file", "a file's times"]
    {
        let said = text(&alone("what_a_part_never_needs_ends_it", &format!("None/{name}")));
        assert!(said.contains("it went on: ") && !said.contains("it went on: -1"), "{name}: {said}");
    }
}

fn opens(path: &Path) -> bool {
    match std::fs::File::open(path) {
        Ok(_) => true,
        Err(e) => {
            assert_eq!(e.raw_os_error(), Some(libc::EACCES), "{}: {e}", path.display());
            false
        }
    }
}

fn no_landlock() -> bool {
    limits_files().inspect_err(|why| eprintln!("skipped: {why}")).is_err()
}

#[test]
fn each_part_opens_its_own_files_only_in_threads_from_before_too() {
    const NAME: &str = "each_part_opens_its_own_files_only_in_threads_from_before_too";
    if let Some(task) = task() {
        let (part, place) = (part_of(&task), Place::new());
        // Threads that were there before: some wait, one is busy, one makes others all the time.
        let paths: Vec<PathBuf> = ["home/file", "downloads/file", "elsewhere/file"].map(|path| place.of(path)).to_vec();
        let mut early = Vec::new();
        for _ in 0..8 {
            let (go, wait) = channel::<Vec<PathBuf>>();
            let (tell, hear) = channel::<Vec<bool>>();
            std::thread::spawn(move || {
                while let Ok(paths) = wait.recv() {
                    tell.send(paths.iter().map(|path| opens(path)).collect()).unwrap();
                }
            });
            go.send(paths.clone()).unwrap();
            assert_eq!(hear.recv().unwrap(), [true; 3], "before");
            early.push((go, hear));
        }
        std::thread::spawn(|| loop {
            std::hint::spin_loop();
        });
        std::thread::spawn(|| loop {
            let _ = std::thread::spawn(|| std::thread::sleep(std::time::Duration::from_micros(300)));
            std::thread::sleep(std::time::Duration::from_micros(100));
        });
        place.enter(part);
        let expected = [part == Part::KeyHolder, part == Part::Files, false];
        let now = |paths: &[PathBuf]| paths.iter().map(|path| opens(path)).collect::<Vec<_>>();
        assert_eq!(now(&paths), expected, "this thread");
        for (go, hear) in &early {
            go.send(paths.clone()).unwrap();
            assert_eq!(hear.recv().unwrap(), expected, "a thread from before");
        }
        let late = std::thread::spawn({
            let paths = paths.clone();
            move || paths.iter().map(|path| opens(path)).collect::<Vec<_>>()
        });
        assert_eq!(late.join().unwrap(), expected, "a new thread");
        // Nor by writing, or listing the folders around it.
        if part != Part::Network {
            let own = place.of(if part == Part::KeyHolder { "home" } else { "downloads" });
            let denied = |result: std::io::Result<()>| assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EACCES));
            denied(std::fs::write(place.of("elsewhere/new"), ""));
            denied(std::fs::rename(own.join("file"), place.of("elsewhere/moved")));
            denied(std::fs::hard_link(own.join("file"), place.of("elsewhere/linked")).map_err(|e| {
                // (from one folder to another it is a move across: Landlock may call it that)
                if e.raw_os_error() == Some(libc::EXDEV) {
                    std::io::Error::from_raw_os_error(libc::EACCES)
                } else {
                    e
                }
            }));
            denied(std::fs::remove_file(place.of("elsewhere/file")));
            denied(std::fs::create_dir(place.of("elsewhere/folder")));
            std::fs::create_dir(own.join("folder")).unwrap();
            std::fs::write(own.join("folder/new"), "new").unwrap();
            std::fs::rename(own.join("folder/new"), own.join("file")).unwrap();
            assert_eq!(std::fs::read_to_string(own.join("file")).unwrap(), "new");
            // A link in its own folder leads nowhere else.
            std::fs::remove_dir(own.join("folder")).unwrap();
            // SAFETY: only asks.
            let parent = unsafe { libc::getppid() };
            assert!(!opens(Path::new(&format!("/proc/{parent}/status"))));
        }
        assert!(!opens(Path::new("/etc/passwd")) && !opens(Path::new("/")) && std::fs::read_to_string("/proc/self/maps").is_ok());
        println!("done");
        return;
    }
    if no_landlock() {
        return;
    }
    for part in LIMITED {
        let output = alone(NAME, &format!("{part:?}"));
        assert!(output.status.success() && text(&output).contains("done"), "{part:?}: {}", text(&output));
    }
}

/// The system leaves out threads that are ending when it limits the others, and still lists them for a moment.
#[test]
fn a_thread_that_is_ending_is_no_alarm() {
    const NAME: &str = "a_thread_that_is_ending_is_no_alarm";
    if task().is_some() {
        for _ in 0..6 {
            std::thread::spawn(|| loop {
                let _ = std::thread::spawn(|| ()).join();
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        return enter(Part::Launcher, &Allowed::default()).unwrap();
    }
    for _ in 0..40 {
        passes_alone(NAME);
    }
}

/// One that goes on without limits is found, also among others that have them.
#[test]
fn a_thread_without_limits_is_found() {
    if task().is_none() {
        return passes_alone("a_thread_without_limits_is_found");
    }
    let (ready, wait) = channel();
    let (_go, stay) = channel::<()>();
    let other = std::thread::spawn(move || {
        // SAFETY: only asks.
        ready.send(unsafe { libc::gettid() }).unwrap();
        let _ = stay.recv();
    });
    let id = wait.recv().unwrap();
    let filter = super::calls::filter(Part::Launcher, std::process::id(), true);
    let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr().cast_mut() };
    // This thread only: without SECCOMP_FILTER_FLAG_TSYNC.
    // SAFETY: `program` and the filter it points to outlive the calls, which only read them.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1u64, 0u64, 0u64, 0u64), 0);
        assert_eq!(libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &program as *const _), 0);
    }
    let own = super::limited("/proc/self", None).unwrap_err();
    // (the one that waits for this test has none either)
    assert!([id, std::process::id() as i32].iter().any(|live| own == format!("thread {live} has no limits")), "{own}");
    assert!(!other.is_finished());
}

#[test]
fn what_the_system_says_of_a_thread_that_ends() {
    // (its name may hold anything)
    let stat = |name: &str, state: &str, flags: u32| format!("41 ({name}) {state} 1 41 41 0 -1 {flags} 0 0");
    for (state, flags) in [("Z", 0), ("X", 0), ("R", 0x40_0044), ("D", 4)] {
        assert!(super::is_ending(&stat("a) S 1 2", state, flags)), "{state} {flags}");
    }
    for (state, flags) in [("R", 0x40_0040), ("S", 0), ("D", 3), ("T", 0x40_0140)] {
        assert!(!super::is_ending(&stat("a) Z 1 4 4 4 4 4", state, flags)), "{state} {flags}");
    }
    assert!(!super::is_ending("") && !super::is_ending("41 (a) R 1") && !super::is_ending("41 (a) R 1 41 41 0 -1 x"));
}

/// What a part writes must not be what runs next, without its limits.
#[test]
fn a_folder_with_programs_in_it_is_not_for_a_part() {
    const NAME: &str = "a_folder_with_programs_in_it_is_not_for_a_part";
    if task().is_some() {
        let place = Place::new();
        std::os::unix::fs::symlink(place.of("home"), place.of("link")).unwrap();
        for folder in ["bin", "user"] {
            std::fs::create_dir(place.of("home").join(folder)).unwrap();
        }
        let refused = |part, home: &str, downloads: &str, word: &str| {
            let error = enter(part, &Allowed { home: Some(place.of(home)), downloads: Some(place.of(downloads)) }).unwrap_err();
            assert!(error.contains(word), "{error}");
        };
        let (path, user) = (std::env::var_os("PATH").unwrap(), std::env::var_os("HOME"));
        // SAFETY: this process has one other thread, which waits for this one.
        let set = |name: &str, value: &std::ffi::OsStr| unsafe { std::env::set_var(name, value) };
        set("PATH", place.of("link/bin").as_os_str());
        refused(Part::KeyHolder, "home", "downloads", "link/bin");
        set("PATH", &path);
        set("HOME", place.of("home/user").as_os_str());
        refused(Part::Files, "elsewhere", "home", "home/user");
        set("HOME", &user.unwrap_or("/nonexistent".into()));
        refused(Part::Files, "home/user", "home", "your Chatty folder is in");
        let program = std::env::current_exe().unwrap();
        let error = enter(Part::KeyHolder, &Allowed { home: program.parent().map(Path::to_owned), downloads: None }).unwrap_err();
        assert!(error.contains("from where programs start"), "{error}");
        place.enter(Part::KeyHolder);
        return;
    }
    if no_landlock() {
        return;
    }
    passes_alone(NAME);
}

/// The folders of /proc are made anew when nobody uses them. The rules must outlast that.
#[test]
fn a_part_still_sees_itself_when_memory_was_short() {
    const NAME: &str = "a_part_still_sees_itself_when_memory_was_short";
    if task().is_some() {
        let place = Place::new();
        let (mut told, mut tell) = std::io::pipe().unwrap();
        place.enter(Part::Network);
        println!("entered");
        std::io::stdout().flush().unwrap();
        let _ = tell.write(b"x");
        let _ = told.read(&mut [0]);
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(proc::read("/proc/self/maps").is_ok() && proc::list("/proc/self/task").is_ok());
        return;
    }
    // (only an administrator can have the system forget what it can)
    let forget = std::thread::spawn(|| {
        for _ in 0..10 {
            let _ = std::fs::write("/proc/sys/vm/drop_caches", "2");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    });
    passes_alone(NAME);
    forget.join().unwrap();
}

#[test]
fn the_key_holder_does_its_work() {
    if task().is_none() {
        return passes_alone("the_key_holder_does_its_work");
    }
    let place = Place::new();
    let home = place.of("home");
    crate::integrity::watch_others(false); // (the launcher's work)
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let store = crate::keystore::KeyStore::new(home.join("chatty"));
    let made = store.create("alice", b"a tall green lamp sings").unwrap();
    crate::hardening::harden_process();
    place.enter(Part::KeyHolder);

    crate::integrity::check_now().unwrap_or_else(|found| panic!("{found}"));
    let again = store.unlock(b"a tall green lamp sings").unwrap();
    assert_eq!(again.public(), made.public());
    store.create_group("friends", &[]).unwrap_err(); // (it reads the store, and asks for members)
    let bob = crate::crypto::Identity::generate();
    crate::keystore::make_private_dir(&home.join("chatty/inbox/onion")).unwrap();
    let (cert, _) = crate::tls::ensure_certificate(&home.join("chatty/inbox"), "bob.example").unwrap();
    assert!(crate::tls::certificate_fingerprint(&cert).is_ok());
    assert_ne!(bob.public(), made.public());
    crate::locked::reserve().unwrap();
    let _ = crate::locked::swap_risk();
    let _ = crate::layers::all(&store, crate::layers::Shown::Window);
    let _ = crate::logging::local_time();
    runtime.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (mut one, mut other) = tokio::net::UnixStream::pair().unwrap();
        one.write_all(b"hello").await.unwrap();
        let mut heard = [0; 5];
        other.read_exact(&mut heard).await.unwrap();
        tokio::task::spawn_blocking(|| ()).await.unwrap();
    });
    // The rest of what was made before the limits goes too: a store has temporary files.
    let left: Vec<_> = std::fs::read_dir(home.join("chatty")).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert!(!left.iter().any(|name| name.to_string_lossy().ends_with(".tmp")), "{left:?}");
}

#[test]
fn the_network_part_does_its_work() {
    if task().is_none() {
        return passes_alone("the_network_part_does_its_work");
    }
    let place = Place::new();
    let (cert, key) = crate::tls::ensure_certificate(&place.of("home/inbox"), "bob.example").unwrap();
    let pin = crate::tls::certificate_fingerprint(&cert).unwrap();
    let server = crate::tls::server_config(&cert, &key).unwrap();
    let path = place.of("home/inbox.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    // (they are made elsewhere, and handed over)
    let calls = [UnixStream::connect(&path).unwrap()];
    let call = std::net::TcpStream::connect(port.local_addr().unwrap()).unwrap();
    crate::integrity::watch_others(false);
    place.enter(Part::Network);

    crate::integrity::start();
    crate::integrity::working().unwrap();
    crate::integrity::check_now().unwrap_or_else(|found| panic!("{found}"));
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    runtime.block_on(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let handed = |stream: UnixStream| {
            stream.set_nonblocking(true).unwrap();
            tokio::net::UnixStream::from_std(stream).unwrap()
        };
        listener.set_nonblocking(true).unwrap();
        port.set_nonblocking(true).unwrap();
        call.set_nonblocking(true).unwrap();
        let (listener, port) = (tokio::net::UnixListener::from_std(listener).unwrap(), tokio::net::TcpListener::from_std(port).unwrap());
        let mut call = tokio::net::TcpStream::from_std(call).unwrap();
        let (mut taken, _) = port.accept().await.unwrap();
        taken.set_nodelay(true).unwrap();
        taken.write_all(b"x").await.unwrap();
        call.read_exact(&mut [0]).await.unwrap();
        let [ours] = calls;
        let theirs = listener.accept().await.unwrap().0;
        let answer = tokio::spawn(async move {
            let mut stream = tokio_rustls::TlsAcceptor::from(server).accept(theirs).await.unwrap();
            stream.write_all(b"hello").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let config = crate::tls::pinned_config(pin, Arc::default());
        let name = crate::tls::server_name("bob.example").unwrap();
        let mut stream = tokio_rustls::TlsConnector::from(config).connect(name, handed(ours)).await.unwrap();
        let mut heard = [0; 5];
        stream.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"hello");
        answer.await.unwrap();
    });
}

#[test]
fn the_part_for_files_does_its_work() {
    if task().is_none() {
        return passes_alone("the_part_for_files_does_its_work");
    }
    struct Nobody;
    impl crate::client::Listener for Nobody {
        fn on_message(&self, _: &str, _: &str, _: Option<&str>) {}
        fn on_notice(&self, text: &str) {
            println!("{text}");
        }
        fn on_file(&self, _: &str, _: &str, _: u64, _: &Path, _: Option<&str>) {}
    }
    use crate::files::{FileInbox, InboxLimits, OutgoingFile};
    let place = Place::new();
    let photo = place.of("elsewhere/photo.jpg");
    std::fs::write(&photo, crate::clean::tests::jpeg_photo(1)).unwrap();
    let sent = place.of("elsewhere/large.bin");
    std::fs::write(&sent, vec![7; 600_000]).unwrap();
    // (the file to send is opened elsewhere, and handed over)
    let mut handed = std::fs::File::open(&photo).unwrap();
    let parts: Vec<_> = OutgoingFile::open(&sent, 1 << 30).unwrap().parts().unwrap().map(Result::unwrap).collect();
    let downloads = place.of("downloads");
    crate::integrity::watch_others(false);
    place.enter(Part::Files);

    let mut bytes = Vec::new();
    handed.read_to_end(&mut bytes).unwrap();
    let cleaned = crate::clean::clean(crate::clean::Kind::of(&bytes).unwrap(), &bytes).unwrap();
    assert!(!cleaned.is_empty());
    let mut inbox = FileInbox::new(downloads.clone(), Arc::new(Nobody), InboxLimits { keep_free: 0, ..InboxLimits::default() });
    for part in &parts {
        inbox.receive("bob", part, None);
    }
    assert_eq!(std::fs::read(downloads.join("bob/large.bin")).unwrap(), vec![7; 600_000]);
    crate::integrity::start();
    crate::integrity::check_now().unwrap_or_else(|found| panic!("{found}"));
    assert!(OutgoingFile::open(&sent, 1 << 30).is_err(), "by its path it can't be opened here");
}

/// What the launcher starts keeps its limits, and runs in them.
#[test]
fn programs_run_within_the_launchers_limits() {
    if task().is_none() {
        return passes_alone("programs_run_within_the_launchers_limits");
    }
    // The guard answers by a system call, which someone else's filter could answer in its place. Ours don't.
    let status = || std::fs::read_to_string("/proc/self/status").unwrap();
    assert!(!only_our_filters(&status()));
    enter(Part::Launcher, &Allowed::default()).unwrap();
    assert!(only_our_filters(&status()) && !only_our_filters(&status().replace("Seccomp_filters:\t1", "Seccomp_filters:\t2")));
    enter(Part::Launcher, &Allowed::default()).unwrap();
    assert!(only_our_filters(&status()), "two of ours");
    // Those that were there before Chatty's are not taken for its own.
    let has = super::filters(&status());
    if has.is_some() {
        assert_eq!(has, Some(2));
        assert!(super::limited("/proc/self", Some(1)).is_ok() && super::limited("/proc/self", has).is_err());
    }
    let output = Command::new("/bin/sh").args(["-c", "cat /proc/self/status; ls / | sort | head -1; sleep 0.01"]).output().unwrap();
    let said = text(&output);
    assert!(output.status.success() && said.contains("Seccomp:\t2") && said.contains("NoNewPrivs:\t1"), "{said}");
    assert!(std::fs::read("/etc/passwd").is_ok());
}

/// Libraries ask that of any file, newer C libraries in another way.
#[test]
fn every_part_may_ask_whether_something_is_a_terminal() {
    const NAME: &str = "every_part_may_ask_whether_something_is_a_terminal";
    if let Some(name) = task() {
        Place::new().enter(part_of(&name));
        let mut settings = [0u64; 16];
        for way in [0x5401, 0x802C_542A, 0x5413] {
            assert_eq!(call(libc::SYS_ioctl, &[0, way, settings.as_mut_ptr() as u64]), -1);
        }
        return;
    }
    for part in ["Launcher", "KeyHolder", "Network", "Files"] {
        let output = alone(NAME, part);
        assert!(output.status.success(), "{part}: {}", text(&output));
    }
}

/// Have the kernel answer from here on as one that doesn't know `call` yet.
fn forget_call(call: i64) {
    let step = |code: u32, jt, jf, k| libc::sock_filter { code: code as u16, jt, jf, k };
    let mut old = [
        step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0),
        step(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 1, call as u32),
        step(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
        step(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let program = libc::sock_fprog { len: old.len() as u16, filter: old.as_mut_ptr() };
    // SAFETY: `program` and what it points to outlive the calls, which only read them.
    unsafe {
        assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1u64, 0u64, 0u64, 0u64), 0);
        let all = libc::SECCOMP_FILTER_FLAG_TSYNC;
        assert_eq!(libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, all, &program as *const _), 0);
    }
}

/// On a system without Landlock, the list of calls alone keeps the network part from changing files. It can
/// still look after itself there.
#[test]
fn without_landlock_the_network_part_only_reads_files() {
    let Some(folder) = task().map(PathBuf::from) else {
        // (removed here: that part can't)
        let place = Place::new();
        let output = alone("without_landlock_the_network_part_only_reads_files", place.of("elsewhere").to_str().unwrap());
        assert!(output.status.success(), "{}", text(&output));
        return;
    };
    forget_call(libc::SYS_landlock_create_ruleset);
    let path = CString::new(folder.join("file").to_str().unwrap()).unwrap();
    crate::integrity::watch_others(false);
    enter(Part::Network, &Allowed::default()).unwrap();
    assert!(limits_files().is_err());
    let open = |flags: libc::c_int| {
        let how = [flags as u64, 0, 0];
        let opened = call(libc::SYS_openat2, &[libc::AT_FDCWD as u64, path.as_ptr() as u64, how.as_ptr() as u64, 24]);
        (opened, std::io::Error::last_os_error().raw_os_error())
    };
    for flags in [libc::O_RDONLY, libc::O_WRONLY, libc::O_RDWR | libc::O_TRUNC] {
        assert_eq!(open(flags), (-1, Some(libc::ENOSYS)));
    }
    assert_eq!(std::fs::read(folder.join("file")).unwrap(), b"text");
    crate::integrity::start();
    crate::integrity::working().unwrap();
    crate::integrity::check_now().unwrap_or_else(|found| panic!("{found}"));
}

#[test]
fn what_a_part_was_given_open_is_closed() {
    const NAME: &str = "what_a_part_was_given_open_is_closed";
    match task().as_deref() {
        Some("before Linux 5.9") => forget_call(libc::SYS_close_range),
        Some(_) => {}
        None => {
            for system in ["now", "before Linux 5.9"] {
                let output = alone(NAME, system);
                assert!(output.status.success(), "{system}: {}", text(&output));
            }
            return;
        }
    }
    let place = Place::new();
    let open: Vec<_> = (0..5).map(|_| std::fs::File::open(place.of("elsewhere")).unwrap()).collect();
    let numbers: Vec<_> = open.into_iter().map(std::os::fd::IntoRawFd::into_raw_fd).collect();
    let _ = proc::read("/proc/self/stat"); // (/proc is open from here on)
                                           // SAFETY: a limit of this process, which stays above the numbers in use here but for the last.
    let high = unsafe {
        let high = libc::fcntl(numbers[0], libc::F_DUPFD_CLOEXEC, 900);
        let lower = libc::rlimit { rlim_cur: 500, rlim_max: 500 };
        assert!(high >= 900 && libc::setrlimit(libc::RLIMIT_NOFILE, &lower) == 0);
        high
    };
    close_others(&[1, 2, numbers[2]]).unwrap();
    let is_open = |fd: i32| std::fs::read_link(format!("/proc/self/fd/{fd}")).ok();
    for (n, &fd) in numbers.iter().enumerate() {
        assert_eq!(is_open(fd).is_some(), n == 2, "{fd}");
    }
    assert!(is_open(high).is_none(), "above the limit");
    assert_eq!(is_open(0).unwrap(), Path::new("/dev/null"));
    assert_ne!(is_open(1).unwrap(), Path::new("/dev/null"));
    assert!(proc::read("/proc/self/stat").is_ok());
    // SAFETY: open, and nobody else's: `numbers` had them.
    drop(unsafe { OwnedFd::from_raw_fd(numbers[2]) });
}

#[test]
fn the_state_is_what_the_system_says() {
    if task().is_none() {
        return passes_alone("the_state_is_what_the_system_says");
    }
    assert_eq!(state(), None);
    let own = std::process::id();
    watch(Part::KeyHolder, own);
    assert!(matches!(state(), Some(State::Open(why)) if why.contains("the part that starts programs is not a process")));
    // (as if all four were this one)
    for part in [Part::Launcher, Part::Network, Part::Files] {
        watch(part, own);
    }
    assert!(matches!(state(), Some(State::Open(why)) if why.contains("no limits")));
    let place = Place::new();
    place.enter(Part::KeyHolder);
    let expected = limits_files().map_or_else(State::NotHere, |()| State::Limited);
    assert_eq!(state(), Some(expected));
    watch(Part::Network, u32::MAX);
    assert!(matches!(state(), Some(State::Open(why)) if why.contains("the network part")));
}
