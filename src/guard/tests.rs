// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux {
    use crate::guard::{self, Loaded, Status};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::{Child, Command, Stdio};

    const VICTIM: &str = "CHATTY_GUARD_VICTIM";
    const TRACED: &str = "CHATTY_GUARD_TRACED";
    const RACE: &str = "CHATTY_GUARD_RACE";
    const CALLCHAIN: u64 = 1 << 5; // PERF_SAMPLE_CALLCHAIN
    const STACK_USER: u64 = 1 << 13; // PERF_SAMPLE_STACK_USER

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

    /// perf_event_open: count (and sample every 100 us) the CPU time of `pid`
    /// (0: this thread, -1: everyone), on `cpu` (-1: any).
    fn profile(pid: i32, cpu: i32, sample_type: u64, inherit: bool) -> std::io::Result<OwnedFd> {
        // struct perf_event_attr, as it was in Linux 4.1 (112 bytes), as 64-bit words.
        let mut attr = [0u64; 14];
        attr[0] = 1 | 112 << 32; // type PERF_TYPE_SOFTWARE, size; config 0: PERF_COUNT_SW_CPU_CLOCK
        attr[2] = 100_000; // sample_period, in ns
        attr[3] = sample_type;
        attr[5] = u64::from(inherit) << 1;
        attr[11] = if sample_type & STACK_USER != 0 { 1024 } else { 0 }; // sample_stack_user
        const PERF_FLAG_FD_CLOEXEC: libc::c_ulong = 8;
        // SAFETY: the kernel reads the 112 bytes that `attr` says it has.
        let fd = unsafe { libc::syscall(libc::SYS_perf_event_open, attr.as_ptr(), pid, cpu, -1, PERF_FLAG_FD_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a new file descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }

    /// Read an event's count.
    fn read_count(event: &OwnedFd) -> std::io::Result<u64> {
        let mut count = [0u8; 8];
        std::fs::File::from(event.try_clone()?).read_exact(&mut count)?;
        Ok(u64::from_ne_bytes(count))
    }

    fn refused<T>(result: std::io::Result<T>) -> bool {
        matches!(result, Err(e) if e.raw_os_error() == Some(libc::EPERM))
    }

    fn victim_command() -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "guard::tests::linux::the_kernel_guard_stops_root_reading_chattys_memory", "--nocapture", "--test-threads=1"])
            .env(VICTIM, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        command
    }

    fn spawn_victim(hold: Option<&std::path::Path>) -> (Child, BufReader<std::process::ChildStdout>) {
        let mut command = victim_command();
        if let Some(dir) = hold {
            command.env("CHATTY_GUARD_HOLD", dir);
        }
        spawn_and_expect(command, "Protected")
    }

    fn spawn_and_expect(mut command: Command, status: &str) -> (Child, BufReader<std::process::ChildStdout>) {
        let mut child = command.spawn().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        // The test runner may have begun a line ("test ... ") before ours.
        while !line.contains("victim:") {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "the victim exited early");
        }
        assert!(line.trim().ends_with(&format!("victim: {status}")), "the victim should be told {status}: {line}");
        (child, out)
    }

    fn skip_reason() -> Option<String> {
        // SAFETY: geteuid cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return Some("needs root".into());
        }
        guard::unsupported_reason()
    }

    /// Whoever got ready before Chatty started gets nothing: Chatty does not start there.
    fn capture_prepared_before_the_start_is_refused() {
        // A process that is being debugged. A copy of this program, which the guard does
        // not know, starts Chatty that way: a process of this one may not ask to be traced.
        let folder = tempfile::tempdir().unwrap();
        let copy = folder.path().join("launcher");
        std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
        let launcher = Command::new(&copy)
            .args(["--exact", "guard::tests::linux::the_kernel_guard_stops_root_reading_chattys_memory", "--nocapture"])
            .env(TRACED, std::env::current_exe().unwrap())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&launcher.stdout).into_owned();
        assert!(said.contains("launcher: Err(Some(1))"), "Chatty started under a debugger: {:?} {said}", launcher.status);

        // One that is being profiled.
        let mut profiled = victim_command();
        // SAFETY: as above.
        unsafe {
            profiled.pre_exec(|| {
                std::mem::forget(profile(0, -1, 0, false).map_err(|_| std::io::Error::from_raw_os_error(libc::EIO))?);
                Ok(())
            })
        };
        assert!(refused(profiled.spawn()), "Chatty started under a profiler");

        // One that inherited it from the program that starts it (perf record does that).
        let event = profile(0, -1, 0, true).expect("a process may profile itself");
        assert!(refused(victim_command().spawn()), "Chatty started under an inherited profiler");
        drop(event);
        // That process was profiled once, and is not any more: Chatty starts.
        let (mut child, _out) = spawn_victim(None);
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// Root starts Chatty again and again, and each time tries to attach a profiler while
    /// the kernel is starting it. Chatty asks the guard whether one got in.
    fn no_profiler_gets_in_during_the_start() {
        let folder = tempfile::tempdir().unwrap();
        let copy = folder.path().join("launcher"); // the guard does not know this one
        std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
        let output = Command::new(&copy)
            .args(["--exact", "guard::tests::linux::the_kernel_guard_stops_root_reading_chattys_memory", "--nocapture"])
            .env(RACE, std::env::current_exe().unwrap())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        eprintln!("{}", said.lines().find(|l| l.contains("race:")).unwrap_or("no result"));
        assert!(output.status.success() && said.contains("race: 0 watched"), "{said}");
    }

    fn race(program: &std::ffi::OsStr) {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        const TRIES: u64 = 40;
        const SIZE: usize = 64 << 20;
        let stop = AtomicBool::new(false);
        let tid = std::fs::read_link("/proc/thread-self").unwrap();
        let children = std::path::Path::new("/proc").join(tid).join("children");
        let (mut watched, mut protected, mut denied) = (0, 0, 0);
        std::thread::scope(|s| {
            // A child shares this program's memory until it has become Chatty. Changing that
            // memory all the time holds the kernel up just where it is switching.
            s.spawn(|| {
                // SAFETY: a new private mapping, which nothing else uses and which is never read.
                let area = unsafe {
                    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE;
                    libc::mmap(std::ptr::null_mut(), SIZE, libc::PROT_READ | libc::PROT_WRITE, flags, -1, 0)
                };
                assert_ne!(area, libc::MAP_FAILED);
                while !stop.load(SeqCst) {
                    // SAFETY: changes only the mapping made above.
                    unsafe {
                        libc::mprotect(area, SIZE, libc::PROT_READ);
                        libc::mprotect(area, SIZE, libc::PROT_READ | libc::PROT_WRITE);
                    }
                }
            });
            s.spawn(|| {
                let mut last = String::new();
                let mut events = Vec::new();
                let mut n = 0;
                while !stop.load(SeqCst) {
                    let now = std::fs::read_to_string(&children).unwrap_or_default();
                    let Some(pid) = now.split_whitespace().next().filter(|p| **p != *last) else { continue };
                    n += 1;
                    std::thread::sleep(std::time::Duration::from_micros(n % 20 * 1000)); // a different moment each time
                    events.clear();
                    events.extend(profile(pid.parse().unwrap(), 0, STACK_USER, false));
                    last = pid.to_owned();
                }
            });
            for _ in 0..TRIES {
                let test = "guard::tests::linux::the_kernel_guard_stops_root_reading_chattys_memory";
                let mut command = Command::new(program);
                command.args(["--exact", test, "--nocapture"]).env_remove(RACE).env(VICTIM, "1").stdin(Stdio::null());
                match command.output() {
                    Ok(output) => match String::from_utf8_lossy(&output.stdout) {
                        said if said.contains("victim: Watched") => watched += 1,
                        said if said.contains("victim: Protected") => protected += 1,
                        _ => denied += 1, // ended before it ran
                    },
                    Err(_) => denied += 1,
                }
            }
            stop.store(true, SeqCst);
        });
        println!("race: {watched} watched, {protected} protected, {denied} refused");
    }

    /// Someone else's folder is not taken for the guard's.
    #[test]
    fn only_an_administrators_folder_is_the_guards() {
        use guard::imp::pinned;
        use std::os::unix::fs::{chown, symlink, PermissionsExt};
        let folder = tempfile::tempdir().unwrap();
        let dir = folder.path().join("guard");
        assert!(!pinned(&dir).unwrap());
        std::fs::create_dir(&dir).unwrap();
        // SAFETY: geteuid cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            assert!(pinned(&dir).is_err(), "an ordinary user's folder");
            return;
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(pinned(&dir).unwrap());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(pinned(&dir).is_err(), "a folder anyone may change");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = folder.path().join("link");
        symlink(&dir, &link).unwrap();
        assert!(pinned(&link).is_err(), "a link");
        chown(&dir, Some(65534), None).unwrap();
        assert!(pinned(&dir).is_err(), "another user's folder");
    }

    /// Root's profiler, once Chatty runs.
    fn profiling_is_refused(pid: u32, bystander: u32) {
        assert!(refused(profile(pid as i32, -1, 0, false)), "root profiled a protected process");
        assert!(refused(profile(pid as i32, 0, STACK_USER, false)), "root profiled a protected process on one processor");
        assert!(refused(profile(-1, 0, STACK_USER, false)), "root copied every program's stack");
        assert!(refused(profile(-1, 0, CALLCHAIN, false)), "root followed every program's stack");
        profile(-1, 0, 0, false).expect("profiling the computer without copying anything still works");
        profile(bystander as i32, -1, STACK_USER, false).expect("an unprotected process can still be profiled");
    }

    /// Nor may root blind, starve or halt it. Each call would change nothing, or be undone at once.
    fn control_is_refused(pid: u32, bystander: u32) {
        let try_all = |pid: u32| {
            let pid = pid as libc::pid_t;
            let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: all zeros is a valid value of this plain struct.
            let param: libc::sched_param = unsafe { std::mem::zeroed() };
            let done = |result: i32| if result == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) };
            // SAFETY: the limits and the priority are valid, and outlive the calls, on processes that this test started.
            unsafe {
                done(libc::prlimit(pid, libc::RLIMIT_NOFILE, std::ptr::null(), &mut limit)).expect("anyone may read the limits");
                [
                    done(libc::prlimit(pid, libc::RLIMIT_NOFILE, &limit, std::ptr::null_mut())),
                    done(libc::sched_setscheduler(pid, libc::SCHED_OTHER, &param)),
                    done(libc::kill(pid, libc::SIGSTOP)),
                ]
            }
        };
        assert!(try_all(pid).into_iter().all(refused), "root controls a protected process");
        assert!(try_all(bystander).iter().all(Result::is_ok), "an unprotected process can still be controlled");
        for pid in [pid, bystander] {
            // SAFETY: no pointers; it lets a halted process go on.
            assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) }, 0, "a signal that does not halt it");
        }
    }

    /// What gets in between the check and the start, while the kernel works on
    /// it, ends Chatty before it runs. Leaving the check out makes that certain.
    fn a_late_profiler_ends_chatty_before_it_runs() {
        let mut loaded = Loaded::load_without(Some("bprm_check_security")).expect("load the guard without its check");
        loaded.enroll_self().expect("enrol this program");
        let event = profile(0, -1, 0, true).expect("a process may profile itself");
        let output = victim_command().output().expect("without the check it is started");
        assert_eq!(output.status.signal(), Some(libc::SIGKILL), "{:?}", output.status);
        assert!(output.stdout.is_empty(), "Chatty ran under a profiler: {}", String::from_utf8_lossy(&output.stdout));
        drop(event);
    }

    /// A Chatty that was being profiled when the guard came says so, and the profiler learns no more.
    fn an_earlier_profiler_is_shut_out() {
        let (mut early, out) = spawn_and_expect(victim_command(), "Off");
        let event = profile(early.id() as i32, -1, 0, false).expect("profiling works without the guard");
        read_count(&event).expect("reading the count works without the guard");
        let mut loaded = Loaded::load().unwrap();
        loaded.enroll_self().unwrap();
        assert!(refused(read_count(&event)), "an event on a protected process can be read");
        // SAFETY: PERF_EVENT_IOC_ENABLE (0x2400) takes no pointer.
        let rc = unsafe { libc::ioctl(std::os::fd::AsRawFd::as_raw_fd(&event), 0x2400, 0) };
        assert!(
            rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM),
            "an event on a protected process can be changed"
        );
        let mut stdin = early.stdin.take().unwrap();
        stdin.write_all(b"again\n").unwrap();
        let mut line = String::new();
        BufReader::new(out).read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "victim: Watched");
        early.kill().unwrap();
        early.wait().unwrap();
    }

    #[test]
    fn a_sandbox_cannot_claim_that_the_guard_is_on() {
        use guard::imp::seccomp_filtered;
        assert!(!seccomp_filtered(Some("Name:\tchatty\nSeccomp:\t0\nSeccomp_filters:\t0\n")));
        assert!(seccomp_filtered(Some("Name:\tchatty\nSeccomp:\t2\nSeccomp_filters:\t1\n")));
        assert!(!seccomp_filtered(Some("Name:\tchatty\n")), "a kernel without seccomp");
        assert!(seccomp_filtered(None), "what cannot be read is not trusted");

        // For real: a filter that answers the guard's prctl with EALREADY ("protected").
        const TEST: &str = "guard::tests::linux::a_sandbox_cannot_claim_that_the_guard_is_on";
        if std::env::var_os(VICTIM).is_some() {
            println!("victim: {:?}", guard::status());
            return;
        }
        let op = |code: u32, k: u32, jt: u8, jf: u8| libc::sock_filter { code: code as u16, jt, jf, k };
        let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
        let equal = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
        let answer = libc::BPF_RET | libc::BPF_K;
        let filter = [
            op(load, 0, 0, 0), // the system call's number
            op(equal, libc::SYS_prctl as u32, 0, 3),
            op(load, 16, 0, 0), // the low half of its first argument (little-endian)
            op(equal, guard::CHATTY_PRCTL as u32, 0, 1),
            op(answer, libc::SECCOMP_RET_ERRNO | libc::EALREADY as u32, 0, 0),
            op(answer, libc::SECCOMP_RET_ALLOW, 0, 0),
        ];
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", TEST, "--nocapture"]).env(VICTIM, "1");
        // SAFETY: only system calls between fork and exec; the program points at `filter`, which the closure owns.
        unsafe {
            command.pre_exec(move || {
                let program = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr().cast_mut() };
                let set =
                    |option: i32, a: libc::c_ulong, b: libc::c_ulong| libc::prctl(option, a, b, 0 as libc::c_ulong, 0 as libc::c_ulong);
                if set(libc::PR_SET_NO_NEW_PRIVS, 1, 0) != 0
                    || set(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER as libc::c_ulong, &program as *const _ as libc::c_ulong) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            })
        };
        let output = command.output().unwrap();
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(said.contains("victim: Unconfirmed"), "{said}");
    }

    #[test]
    fn the_kernel_guard_stops_root_reading_chattys_memory() {
        if std::env::var_os(VICTIM).is_some() {
            // The victim: a process running Chatty's (here: this test's) program.
            if let Some(dir) = std::env::var_os("CHATTY_GUARD_HOLD") {
                assert!(guard::imp::hold(std::path::Path::new(&dir)), "the guard cannot be held");
            }
            println!("victim: {:?}", guard::status());
            for _ in std::io::stdin().lines() {
                let status = guard::status(); // asked again, until the test lets go
                if status == guard::Status::Watched {
                    let found = crate::integrity::check_now().expect_err("the watchdog does not mind");
                    assert!(found.all().contains(&crate::integrity::Finding::WatchedFromStart), "{found}");
                }
                println!("victim: {status:?}");
            }
            return;
        }
        if let Some(program) = std::env::var_os(RACE) {
            race(&program);
            return;
        }
        if let Some(program) = std::env::var_os(TRACED) {
            // The launcher: start Chatty in a process that asked to be traced. Prints why that failed.
            let mut command = Command::new(program);
            command.arg("--list");
            // SAFETY: only a system call between fork and exec.
            unsafe {
                command.pre_exec(|| match libc::ptrace(libc::PTRACE_TRACEME, 0, 0usize, 0usize) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::from_raw_os_error(libc::EIO)), // not the refusal looked for
                })
            };
            println!("launcher: {:?}", command.spawn().map_err(|e| e.raw_os_error()));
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
        profiling_is_refused(pid, bystander.id());
        control_is_refused(pid, bystander.id());
        capture_prepared_before_the_start_is_refused();
        no_profiler_gets_in_during_the_start();

        // Unloaded, the same reads work again: it was the guard that refused.
        drop(loaded);
        assert_eq!(guard::status(), Status::Off);
        let address = readable_address(pid).expect("maps readable without the guard");
        read_memory(pid, address).expect("memory readable without the guard");
        attach(pid).expect("attach works without the guard");
        drop(profile(pid as i32, -1, STACK_USER, false).expect("profiling works without the guard"));
        drop(profile(-1, 0, STACK_USER | CALLCHAIN, false).expect("so does copying every program's stack"));
        a_late_profiler_ends_chatty_before_it_runs();
        an_earlier_profiler_is_shut_out();
        assert_eq!(guard::status(), Status::Off);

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
        // Also after one that was cut short between the old guard and the new.
        std::fs::rename(&dir, guard::imp::new_dir(&dir)).unwrap();
        guard::install(&dir).expect("install the guard after an install that was cut short");
        assert_eq!(guard::status(), Status::Protected);
        assert!(dir.exists() && !guard::imp::new_dir(&dir).exists());
        // Not even root can strike Chatty off the list.
        let data = aya::maps::MapData::from_pin(dir.join("protected")).unwrap();
        const BPF_F_RDONLY_PROG: u32 = 1 << 7;
        assert_ne!(data.info().unwrap().map_flags() & BPF_F_RDONLY_PROG, 0, "other BPF programs can change the list");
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
    // Any process may ask, and gets an answer, never a panic.
    let status = crate::guard::status();
    assert!(!status.to_string().is_empty());
}
