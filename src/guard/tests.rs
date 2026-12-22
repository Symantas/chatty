// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux {
    use crate::guard::{self, Loaded, Status};
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, Command, Stdio};

    const VICTIM: &str = "CHATTY_GUARD_VICTIM";

    /// One readable address of `pid`, from its memory map.
    fn readable_address(pid: u32) -> std::io::Result<usize> {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
        let line = maps.lines().find(|l| l.split_whitespace().nth(1).is_some_and(|p| p.starts_with('r'))).expect("a readable mapping");
        Ok(usize::from_str_radix(line.split('-').next().unwrap(), 16).unwrap())
    }

    /// Read 16 bytes of another process's memory, as a memory scanner would.
    fn read_memory(pid: u32, address: usize) -> std::io::Result<()> {
        let mut buffer = [0u8; 16];
        let local = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
        let remote = libc::iovec { iov_base: address as *mut libc::c_void, iov_len: buffer.len() };
        // SAFETY: both iovecs describe 16 bytes; the local one is our own buffer.
        let n = unsafe { libc::process_vm_readv(pid as libc::pid_t, &local, 1, &remote, 1, 0) };
        if n < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Attach a debugger (without stopping the process), then let go.
    fn attach(pid: u32) -> std::io::Result<()> {
        // SAFETY: PTRACE_SEIZE/DETACH on a child we own, with null addr/data.
        let rc = unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid as libc::pid_t, 0usize, 0usize) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: as above.
        unsafe { libc::ptrace(libc::PTRACE_DETACH, pid as libc::pid_t, 0usize, 0usize) };
        Ok(())
    }

    fn spawn_victim(hold: Option<&std::path::Path>) -> (Child, BufReader<std::process::ChildStdout>) {
        let mut command = Command::new(std::env::current_exe().unwrap());
        if let Some(dir) = hold {
            command.env("CHATTY_GUARD_HOLD", dir);
        }
        let mut child = command
            .args(["--exact", "guard::tests::linux::the_kernel_guard_stops_root_reading_chattys_memory", "--nocapture", "--test-threads=1"])
            .env(VICTIM, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        // The test runner may have begun a line ("test ... ") before ours.
        while !line.contains("victim:") {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "the victim exited early");
        }
        assert!(line.trim().ends_with("victim: Protected"), "the guard did not cover the victim: {line}");
        (child, out)
    }

    fn skip_reason() -> Option<String> {
        // SAFETY: geteuid cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return Some("needs root".into());
        }
        guard::unsupported_reason()
    }

    #[test]
    fn the_kernel_guard_stops_root_reading_chattys_memory() {
        if std::env::var_os(VICTIM).is_some() {
            // The victim: a process running Chatty's (here: this test's) program.
            if let Some(dir) = std::env::var_os("CHATTY_GUARD_HOLD") {
                assert!(guard::imp::hold(std::path::Path::new(&dir)), "the guard cannot be held");
            }
            println!("victim: {:?}", guard::status());
            let _ = std::io::stdin().lines().count(); // until the test lets go
            return;
        }
        // Where the test is meant to run (the "guard" job of tests.yml), a skip is a failure.
        let required = std::env::var_os("CHATTY_GUARD_REQUIRED").is_some();
        if let Some(reason) = skip_reason() {
            assert!(!required, "the kernel guard test cannot run: it {reason}");
            eprintln!("skipped: the kernel guard test {reason}");
            return;
        }
        assert_eq!(guard::status(), Status::Off, "a guard is already loaded on this machine");

        // An unprotected process stays readable: the guard is not a blanket ban.
        let mut bystander = Command::new("sleep").arg("30").spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let address = readable_address(bystander.id()).unwrap();

        let mut loaded = match Loaded::load() {
            Ok(loaded) => loaded,
            Err(e) if e.0.starts_with(guard::imp::REFUSED) && !required => {
                eprintln!("skipped: {e}; bpf/check.sh tests the guard's code on such kernels");
                let _ = bystander.kill();
                let _ = bystander.wait();
                return;
            }
            Err(e) => panic!("load the guard: {e}"),
        };
        loaded.enroll_self().expect("enrol this program");
        assert_eq!(guard::status(), Status::Protected);
        let (mut victim, _out) = spawn_victim(None);
        let pid = victim.id();

        // Root (this test) can no longer look into a protected process.
        // (Its map of addresses is another matter: since Linux 6.14 or so,
        // CAP_PERFMON is enough for that, and the kernel does not ask the guard.)
        if let Ok(address) = readable_address(pid) {
            assert!(read_memory(pid, address).is_err(), "process_vm_readv read a mapped address of a protected process");
        }
        assert!(std::fs::File::open(format!("/proc/{pid}/mem")).is_err(), "/proc/<pid>/mem opened");
        assert!(read_memory(pid, 0x10000).is_err(), "process_vm_readv read a protected process");
        assert!(attach(pid).is_err(), "a debugger attached to a protected process");
        read_memory(bystander.id(), address).expect("an unprotected process is still readable");

        // Unloaded, the same reads work again: it was the guard that refused.
        drop(loaded);
        assert_eq!(guard::status(), Status::Off);
        let address = readable_address(pid).expect("maps readable without the guard");
        read_memory(pid, address).expect("memory readable without the guard");
        attach(pid).expect("attach works without the guard");

        // Installed (pinned), it outlives the loader, records refusals and comes off again.
        let dir = std::path::PathBuf::from(format!("/sys/fs/bpf/chatty-guard-test-{}", std::process::id()));
        guard::install(&dir).expect("install the guard");
        assert_eq!(guard::status(), Status::Protected);
        assert!(read_memory(pid, address).is_err());
        let report = guard::report(&dir).unwrap();
        assert!(report.denied_total >= 1);
        let last = report.recent.last().unwrap();
        assert_eq!((last.attacker_pid, last.target_pid), (std::process::id(), pid));
        // Installing again (an upgrade) keeps it on throughout.
        guard::install(&dir).expect("reinstall the guard");
        assert_eq!(guard::status(), Status::Protected);
        // Not even root can strike Chatty off the list.
        let data = aya::maps::MapData::from_pin(dir.join("protected")).unwrap();
        let mut protected: aya::maps::HashMap<_, [u64; 2], u32> = aya::maps::Map::from_map_data(data).unwrap().try_into().unwrap();
        let id = protected.keys().next().unwrap().unwrap();
        assert!(protected.remove(&id).is_err(), "the list of protected programs can be changed");
        drop(protected);

        // A Chatty that holds the guard keeps it on when it is removed, until it closes.
        let (mut holder, _holder_out) = spawn_victim(Some(&dir));
        assert!(guard::remove(&dir).unwrap());
        assert!(!guard::remove(&dir).unwrap());
        std::thread::sleep(std::time::Duration::from_secs(1));
        assert_eq!(guard::status(), Status::Protected, "removing the guard took it from an open Chatty");
        assert!(read_memory(pid, address).is_err());
        holder.kill().unwrap();
        holder.wait().unwrap();
        // The kernel lets go of it a moment later.
        let start = std::time::Instant::now();
        while guard::status() != Status::Off {
            assert!(start.elapsed().as_secs() < 10, "the guard stayed after everyone let go");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        read_memory(pid, address).expect("memory readable after removal");

        victim.stdin.take().unwrap().write_all(b"").unwrap();
        assert!(victim.wait().unwrap().success());
        let _ = bystander.kill();
        let _ = bystander.wait();
    }
}

#[test]
fn the_guard_reports_its_status_without_rights() {
    // Any process may ask; the answer is one of the four, never a panic.
    let status = crate::guard::status();
    assert!(!status.to_string().is_empty());
}
