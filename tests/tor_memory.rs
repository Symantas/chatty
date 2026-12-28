// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! Other programs of yours against the memory of Chatty's Tor and lyrebird: who your friends are is in it.
//!
//! These need a real Tor: in CI, Chatty's own; elsewhere they are skipped where there is none it would run.
#![cfg(target_os = "linux")]
mod common;

use std::fs::File;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chatty::logging;
use chatty::tor::{memory, FindTor, Memory, OnionService};
use chatty::tor_auth::nobody;
use chatty::tor_bundle::{own_in, Program};

/// The folder of Chatty's own Tor, in the test program started again as an ordinary user.
const TOR: &str = "CHATTY_TEST_OWN_TOR";

/// Run the test `name` with a real Tor and as an ordinary user: root may read every program.
fn with_tor(name: &str, test: impl FnOnce(&Program)) {
    if let Some(home) = std::env::var_os(TOR) {
        return test(&own_in(Path::new(&home)).unwrap());
    }
    let kept = Path::new(env!("CARGO_TARGET_TMPDIR")).join("data with tor/chatty/tor");
    if std::env::var_os("CI").is_none() && own_in(&kept).is_err() {
        return eprintln!("there is no Tor of Chatty's own: skipped");
    }
    let tor = common::data_with_tor().join("chatty/tor");
    // That user may not be able to reach the files where they are.
    let dir = tempfile::Builder::new().permissions(PermissionsExt::from_mode(0o755)).tempdir().unwrap();
    let script = r#"cp -r "$1" "$3/tor" && cp "$2" "$3/test" && mkdir "$3/tmp""#;
    let copied = Command::new("sh").args(["-c", script, "sh"]).arg(tor).arg(std::env::current_exe().unwrap()).arg(dir.path()).status();
    assert!(copied.unwrap().success());
    let mut command = Command::new(dir.path().join("test"));
    command.args([name, "--exact", "--nocapture"]).env(TOR, dir.path().join("tor")).env("TMPDIR", dir.path().join("tmp"));
    if chatty::hardening::euid() == 0 {
        assert!(Command::new("chown").args(["-R", "65534:65534"]).arg(dir.path()).status().unwrap().success());
        command.env("HOME", "/nonexistent").current_dir("/").uid(65534).gid(65534);
    }
    let output = command.output().unwrap();
    let said = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    println!("{said}");
    assert!(output.status.success() && said.contains("1 passed"), "it failed as an ordinary user");
}

/// The processes with `argument` among their arguments.
fn running(argument: &str) -> Vec<u32> {
    let pids = std::fs::read_dir("/proc").unwrap().flatten().filter_map(|entry| entry.file_name().to_str()?.parse().ok());
    let has = |pid: &u32| {
        let arguments = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        arguments.split(|&b| b == 0).any(|a| a == argument.as_bytes())
    };
    pids.filter(has).collect()
}

/// Try to open the memory of the process with `argument`, from when it appears for as long as `during` takes.
/// Whoever has it open can read it from then on, whatever is closed later. Whether it was there, and its memory.
fn attack<T>(argument: String, during: impl FnOnce() -> T) -> (T, bool, Option<File>) {
    let done = Arc::new(AtomicBool::new(false));
    let end = done.clone();
    let attacker = std::thread::spawn(move || {
        let mut there = false;
        while !end.load(Ordering::SeqCst) {
            for pid in running(&argument) {
                there = true;
                match File::open(format!("/proc/{pid}/mem")) {
                    Ok(memory) => return (true, Some(memory)),
                    Err(e) => assert!(matches!(e.kind(), ErrorKind::PermissionDenied | ErrorKind::NotFound), "{e}"),
                }
            }
        }
        (there, None)
    });
    let result = during();
    done.store(true, Ordering::SeqCst);
    let (there, memory) = attacker.join().unwrap();
    (result, there, memory)
}

fn start(tor: &Program, dir: &Path) -> Result<OnionService, String> {
    let tor = tor.clone();
    let find: FindTor = Arc::new(move || Ok(tor.clone()));
    OnionService::start_with(find, dir, 7878, chatty::tor::Place::here(1), false, nobody(), logging::silent())
}

#[test]
fn nobody_opens_tors_memory_while_it_starts() {
    with_tor("nobody_opens_tors_memory_while_it_starts", |tor| {
        // The attacker is quick enough: started from its file, Tor is open to it, and holds the key of your address.
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o700)).unwrap();
        let data = dir.path().join("tor").display().to_string();
        let (onion, mut command) = (dir.path().join("onion"), tor.command());
        command.args(["-f", "/nonexistent", "--ignore-missing-torrc", "--SocksPort", "0", "--DisableNetwork", "1"]);
        command.arg("--DataDirectory").arg(&data).arg("--HiddenServiceDir").arg(&onion).args(["--HiddenServicePort", "1"]);
        let (mut child, _, opened) = attack(data, || {
            let child = command.stdout(std::process::Stdio::null()).spawn().unwrap();
            let start = Instant::now();
            while !onion.join("hostname").exists() {
                assert!(start.elapsed() < Duration::from_secs(30), "Tor did not start");
                std::thread::sleep(Duration::from_millis(10));
            }
            child
        });
        let key = std::fs::read(onion.join("hs_ed25519_secret_key")).unwrap()[32..64].to_vec();
        let found = opened.is_some_and(|memory| holds(&memory, child.id(), &key));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(found, "the attack works on a Tor that is started from its file");

        let mut seen = 0;
        for _ in 0..20 {
            let dir = tempfile::tempdir().unwrap();
            let data = dir.path().join("tor").display().to_string();
            let (service, there, opened) = attack(data, || start(tor, dir.path()));
            drop(service.unwrap());
            assert!(opened.is_none(), "it got in");
            assert_eq!(memory(), Some(Memory::Closed));
            seen += usize::from(there);
        }
        assert_eq!(seen, 20, "the attacker saw every Tor");
    });
}

/// Whether the memory of `pid` holds `wanted`.
fn holds(memory: &File, pid: u32, wanted: &[u8]) -> bool {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    maps.lines().filter(|line| line.contains(" rw")).any(|line| {
        let (start, end) = line.split(' ').next().unwrap().split_once('-').unwrap();
        let [start, end] = [start, end].map(|at| u64::from_str_radix(at, 16).unwrap());
        let mut bytes = vec![0; (end - start) as usize];
        memory.read_exact_at(&mut bytes, start).is_ok() && bytes.windows(wanted.len()).any(|here| here == wanted)
    })
}

/// Lyrebird knows your bridges. Chatty starts it, closed, and Tor goes through it.
#[test]
fn lyrebird_is_closed_too_and_tor_uses_it() {
    with_tor("lyrebird_is_closed_too_and_tor_uses_it", |tor| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("identity.key"), "").unwrap(); // a Chatty folder
        let relay: PathBuf = dir.path().join("in bóx");
        std::fs::create_dir(&relay).unwrap();
        // Its bridge is here: that somebody comes is all that this test needs to see.
        let bridge = TcpListener::bind("127.0.0.1:0").unwrap();
        bridge.set_nonblocking(true).unwrap();
        let print = "0123456789ABCDEF0123456789ABCDEF01234567";
        let line = format!("obfs4 {} {print} cert={} iat-mode=0", bridge.local_addr().unwrap(), "A".repeat(70));
        std::fs::write(dir.path().join("bridges.txt"), line).unwrap();
        // (the lyrebirds of other tests are other processes' children)
        let mine = || -> Vec<u32> {
            let parent = format!("PPid:\t{}\n", std::process::id());
            let ours = |pid: &u32| std::fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|status| status.contains(&parent));
            running("lyrebird").into_iter().filter(ours).collect()
        };
        let (service, there, opened) = attack("lyrebird".into(), || start(tor, &relay));
        let service = service.unwrap();
        assert!(there && opened.is_none());
        assert_eq!(memory(), Some(Memory::Closed));
        let begun = Instant::now();
        while bridge.accept().is_err() {
            assert!(begun.elapsed() < Duration::from_secs(30), "Tor does not use its bridge");
            std::thread::sleep(Duration::from_millis(20));
        }
        // Without it, Tor reaches nothing: both are started again.
        let [first] = mine()[..] else { panic!("one lyrebird") };
        assert!(Command::new("kill").args(["-KILL", &first.to_string()]).status().unwrap().success());
        let mut restarts = service.restarts.clone();
        while *restarts.borrow_and_update() == 0 {
            assert!(begun.elapsed() < Duration::from_secs(60), "it is not started again");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(matches!(mine()[..], [second] if second != first));
        drop(service);
        assert_eq!(mine(), [0u32; 0], "it ends with Tor");
    });
}
