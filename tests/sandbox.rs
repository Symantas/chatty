// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The parts of a chat together, each in its limits: what is left of them when one ends.
#![cfg(target_os = "linux")]
mod common;

use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chatty::sandbox::{enter, overstepped, Allowed, Part};
use chatty::tor::{stop_all, FindTor, OnionService, Place};
use chatty::tor_bundle::{locate, own_in, Program};

const PART: &str = "CHATTY_TEST_PART";
const HOME: &str = "CHATTY_TEST_PART_HOME";
const NAME: &str = "a_key_holder_that_is_ended_leaves_no_tor_and_no_lyrebird";

fn start(part: &str, home: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args([NAME, "--exact", "--nocapture"]).env(PART, part).env(HOME, home);
    command
}

/// Chatty's own Tor, with its lyrebird, or else one that does nothing.
fn tor(home: &Path) -> FindTor {
    if std::env::var_os("CI").is_some() {
        let own = common::data_with_tor().join("chatty/tor");
        return Arc::new(move || own_in(&own));
    }
    if locate().is_ok() {
        return Arc::new(locate);
    }
    let program = home.join("idle-tor");
    let script = r#"#!/bin/sh
while [ $# -gt 0 ]; do
    case "$1" in
        --HiddenServiceDir) keys=$2 ;;
        --SocksPort) socks=$(echo "$2" | sed 's/^unix:"\(.*\)".*$/\1/') ;;
    esac
    shift
done
echo 2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion > "$keys/hostname"
echo "[notice] Opened Socks listener connection (ready) on $socks"
echo "[notice] Bootstrapped 5% (conn): Connecting"
exec sleep 300
"#;
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    Arc::new(move || Ok(Program { path: program.clone().into_os_string(), libraries: None, transports: None, own: false }))
}

/// The processes that `parent` started and that still run: number and name.
fn children(parent: u32) -> Vec<(String, String)> {
    let child = |entry: std::fs::DirEntry| {
        let stat = std::fs::read_to_string(entry.path().join("stat")).ok()?;
        let mut rest = stat.rsplit_once(')')?.1.split_whitespace();
        let runs = rest.next()? != "Z";
        let arguments = std::fs::read(entry.path().join("cmdline")).ok()?;
        let called = String::from_utf8_lossy(arguments.split(|&b| b == 0).next()?).into_owned();
        (runs && rest.next()? == parent.to_string()).then(|| (stat.split_once(" ").unwrap().0.to_owned(), called))
    };
    std::fs::read_dir("/proc").unwrap().flatten().filter_map(child).collect()
}

fn launcher(home: &Path) {
    enter(Part::Launcher, &Allowed::default()).unwrap();
    let inbox = home.join("inbox");
    let find = tor(home);
    let bridge = "192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567";
    let disguised = find().unwrap().transports.is_some();
    let line = if disguised { format!("obfs4 {bridge} cert={} iat-mode=0", "A".repeat(70)) } else { bridge.to_owned() };
    std::fs::write(home.join("identity.key"), "").unwrap(); // a Chatty folder
    std::fs::write(home.join("bridges.txt"), line).unwrap();
    let nobody = chatty::tor_auth::nobody();
    let service =
        OnionService::start_with(find, &inbox, 7878, Place::inbox_in(&inbox).unwrap().unwrap(), true, nobody, chatty::logging::silent())
            .unwrap();
    let running = children(std::process::id());
    assert_eq!(running.len(), if disguised { 2 } else { 1 }, "{running:?}");
    assert_eq!(running.iter().any(|(_, name)| name.contains("lyrebird")), disguised, "{running:?}");
    for (pid, name) in &running {
        // They run within the launcher's limits.
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        assert!(status.contains("Seccomp:\t2") && status.contains("NoNewPrivs:\t1"), "{name}: {status}");
        println!("started {pid}");
    }
    let ended = start("key holder", home).status().unwrap();
    println!("{}", overstepped(Part::KeyHolder, ended.signal().expect("ended by the system")).unwrap());
    stop_all();
    // At once, as when Chatty is tampered with: nothing cleans up.
    std::mem::forget(service);
    std::process::exit(0);
}

fn key_holder(home: &Path) {
    enter(Part::KeyHolder, &Allowed { home: Some(home.to_owned()), downloads: None }).unwrap();
    let _ = std::net::TcpStream::connect("127.0.0.1:9");
    println!("it went on");
}

#[test]
fn a_key_holder_that_is_ended_leaves_no_tor_and_no_lyrebird() {
    if let Some(part) = std::env::var_os(PART) {
        let home = std::env::var_os(HOME).unwrap();
        return if part == "launcher" { launcher(Path::new(&home)) } else { key_holder(Path::new(&home)) };
    }
    let home = tempfile::tempdir().unwrap();
    let output = start("launcher", home.path()).output().unwrap();
    let said = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success() && said.contains("the part with your keys asked the system"), "{said}");
    assert!(!said.contains("it went on"), "{said}");
    let started: Vec<&str> = said.lines().filter_map(|line| line.split_once("started ").map(|(_, pid)| pid)).collect();
    assert!(!started.is_empty(), "{said}");
    let asked = Instant::now();
    while started.iter().any(|pid| runs(pid)) {
        assert!(asked.elapsed() < Duration::from_secs(3), "one goes on: {started:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn runs(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| !stat.rsplit_once(')').unwrap().1.starts_with(" Z"))
}
