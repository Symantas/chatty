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

fn is_child() -> bool {
    std::env::var_os(CHILD).is_some()
}

/// Wait for the watchdog; returning means it missed the tampering.
#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
mod linux_only {
    use super::*;
    use crate::integrity::linux::{foreign, parse_maps, tracer_pid};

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
            assert!(matches!(check_now(), Err(Finding::CodeModified(_))), "{:?}", check_now());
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
            assert!(matches!(check_now(), Err(Finding::ForeignCode(_))), "{:?}", check_now());
            wait_for_the_watchdog();
        }
        assert_eq!(in_child("linux_only::injected_code_stops_chatty").code(), Some(TAMPER_EXIT));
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
    fn debugging_on_purpose_is_allowed() {
        if is_child() {
            crate::hardening::harden_process();
            assert!(allow_debugging());
            return;
        }
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "integrity::tests::linux_only::debugging_on_purpose_is_allowed", "--nocapture"])
            .env(CHILD, "1")
            .env(ALLOW_DEBUGGING, "1")
            .status()
            .unwrap();
        assert!(status.success());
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
";
        let m = parse_maps(maps);
        assert_eq!(m.len(), 9);
        assert_eq!(
            (m[1].start, m[1].end, m[1].inode, m[1].path.as_str()),
            (0x55d0c0a20000, 0x55d0c0b00000, 1311, "/home/me/.local/bin/chatty")
        );
        assert_eq!(m[4].path, "");
        let known = [CodeRegion { start: m[1].start, end: m[1].end, inode: 1311, name: "chatty".into(), hash: [0; 32] }];
        let verdicts: Vec<bool> = m.iter().map(|m| foreign(m, &known).is_some()).collect();
        // data; chatty (known); libc and a late NSS module (system); anonymous rwx;
        // memfd; /tmp library; vdso; uprobes
        assert_eq!(verdicts, [false, false, false, false, true, true, true, false, true]);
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
