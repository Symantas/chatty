// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! `tor::stop_all` ends every Tor of the program, so this test has a program to itself.
#![cfg(unix)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use chatty::tor::{stop_all, OnionService};
use chatty::tor_auth::nobody;
use chatty::tor_bundle::Program;

#[test]
fn stop_all_ends_every_tor_at_once_and_for_good() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("idle-tor");
    let script = format!(
        r#"#!/bin/sh
echo $$ >> '{}/pids'
while [ $# -gt 0 ]; do
    [ "$1" != --HiddenServiceDir ] || keys=$2
    shift
done
echo 2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion > "$keys/hostname"
echo "[notice] Bootstrapped 5% (conn): Connecting"
exec sleep 300
"#,
        dir.path().display()
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let find = Arc::new(move || Ok(Program { path: program.clone().into_os_string(), libraries: None, transports: None, own: false }));
    let start = |name: &str| {
        OnionService::start_with(
            find.clone(),
            &dir.path().join(name),
            7878,
            chatty::tor::Place::here(1),
            false,
            nobody(),
            chatty::logging::silent(),
        )
        .unwrap()
    };
    let services = [start("relay"), start("inbox")];
    stop_all();
    let pids = || std::fs::read_to_string(dir.path().join("pids")).unwrap();
    let runs = |pid: &str| std::process::Command::new("kill").args(["-0", pid]).output().unwrap().status.success();
    let asked = Instant::now();
    while pids().lines().any(runs) {
        assert!(asked.elapsed() < Duration::from_secs(5), "a Tor goes on");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_secs(2)); // when it would have been started again
    assert_eq!(pids().lines().count(), 2, "no new ones");
    drop(services);
}
