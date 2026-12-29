// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What an open chat costs a computer while nobody writes: battery and memory.
//!
//! The real program, all of its parts, with a stand-in for Tor. Not part of the normal run, as it
//! wants a computer that does nothing else:
//!
//!     cargo test --release --test idle -- --ignored --nocapture
//!
//! `CHATTY_BENCH_SECONDS` says how long to look (default 20).
#![cfg(target_os = "linux")]

mod common;
#[path = "common/fake_tor.rs"]
mod fake_tor;
#[path = "common/program.rs"]
mod program;

use std::collections::BTreeMap;
use std::time::Duration;

use program::*;

/// What a process used so far.
#[derive(Clone, Debug, Default)]
struct Used {
    /// Nanoseconds of processor time.
    cpu: u64,
    /// How often one of its threads was woken up.
    wakeups: u64,
    /// Kilobytes in memory that are its own, not a file's.
    own_memory: u64,
    /// The same by thread, for the ones that are busy.
    threads: BTreeMap<String, (u64, u64)>,
}

/// Each process of the chat that `pid` started, but not those of the stand-in Tor.
fn parts(pid: u32) -> BTreeMap<u32, Used> {
    let (mut found, mut look_at) = (BTreeMap::new(), vec![pid]);
    while let Some(pid) = look_at.pop() {
        let mut used = Used::default();
        for thread in std::fs::read_dir(format!("/proc/{pid}/task")).into_iter().flatten().flatten() {
            let read = |name: &str| std::fs::read_to_string(thread.path().join(name)).unwrap_or_default();
            look_at.extend(read("children").split_ascii_whitespace().filter_map(|child| child.parse::<u32>().ok()));
            let cpu = read("schedstat").split(' ').next().and_then(|n| n.parse::<u64>().ok()).unwrap_or(0);
            let wakeups = number(&read("status"), "voluntary_ctxt_switches:");
            used.threads.insert(format!("{} {}", read("comm").trim(), thread.file_name().to_string_lossy()), (cpu, wakeups));
            used.cpu += cpu;
            used.wakeups += wakeups;
        }
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        used.own_memory = number(&status, "RssAnon:") + number(&status, "RssShmem:");
        if status.lines().next().is_some_and(|name| name.contains("chatty")) {
            found.insert(pid, used);
        }
    }
    found
}

fn number(status: &str, name: &str) -> u64 {
    let line = status.lines().find_map(|line| line.strip_prefix(name)).unwrap_or_default();
    line.trim().trim_end_matches(" kB").parse().unwrap_or(0)
}

#[test]
#[ignore]
fn an_open_chat_that_nobody_writes_in() {
    let seconds: u64 = std::env::var("CHATTY_BENCH_SECONDS").ok().and_then(|n| n.parse().ok()).unwrap_or(20);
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
    let mut alice = Terminal::start_with(&dir.path().join("alice"), "chat", "stty rows 40 cols 120; echo at $(tty) now; ", |command| {
        command
            .env("CHATTY_TOR", stand_in_tor())
            .env("CHATTY_TEST_ONION", fake_tor::onion("alice"))
            .env("CHATTY_TEST_TOR", tor.folder.lock().unwrap().as_ref().unwrap())
            .env("CHATTY_TEST_SOCKS", tor.socks());
    });
    alice.expect("Welcome back");
    alice.type_keys(ALICE_PW);
    std::thread::sleep(Duration::from_millis(500)); // or Enter would be part of a paste
    alice.type_keys("\r");
    bob.expect("alice is online");
    std::thread::sleep(Duration::from_secs(8)); // until all that comes with the start is done
    let before = parts(alice.child.id());
    std::thread::sleep(Duration::from_secs(seconds));
    let after = parts(alice.child.id());
    assert!(before.len() >= 2 && before.keys().eq(after.keys()), "{before:?} {after:?}");
    let (mut cpu, mut wakeups, mut memory) = (0.0, 0.0, 0.0);
    for (pid, now) in &after {
        let was = &before[pid];
        let each = |now: u64, was: u64| (now - was) as f64 / seconds as f64;
        let (one_cpu, one_wakeups, one_memory) =
            (each(now.cpu, was.cpu) / 1e6, each(now.wakeups, was.wakeups), now.own_memory as f64 / 1024.0);
        println!("  part: {one_cpu:.2} ms of processor time a second, {one_wakeups:.1} wakeups a second, {one_memory:.1} MiB of its own");
        for (name, (cpu, wakeups)) in &now.threads {
            let was = was.threads.get(name).copied().unwrap_or_default();
            println!("      {name}: {:.2} ms, {:.1} wakeups", each(*cpu, was.0) / 1e6, each(*wakeups, was.1));
        }
        (cpu, wakeups, memory) = (cpu + one_cpu, wakeups + one_wakeups, memory + one_memory);
    }
    println!(
        "idle chat, {} parts: {cpu:.2} ms of processor time a second ({:.3}% of a core), {wakeups:.1} wakeups a second, {memory:.1} MiB",
        after.len(),
        cpu / 10.0
    );
    // It sleeps until something happens, and another size of the window is that: it is drawn anew at once.
    let shown = alice.text();
    let tty = shown.split_once("at /dev/").unwrap().1.split_once(" now").unwrap().0;
    while alice.shown.recv_timeout(Duration::from_millis(500)).is_ok() {}
    let start = std::time::Instant::now();
    assert!(std::process::Command::new("stty")
        .args(["-F", &format!("/dev/{tty}"), "rows", "30", "cols", "90"])
        .status()
        .unwrap()
        .success());
    alice.shown.recv_timeout(Duration::from_secs(1)).expect("it did not draw itself anew");
    println!("another size of the window: drawn after {:.0} ms", start.elapsed().as_secs_f64() * 1e3);
}
