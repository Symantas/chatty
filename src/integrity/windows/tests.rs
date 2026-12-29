// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

use super::*;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

const CHILD: &str = "CHATTY_WINDOWS_CHILD";

/// Test `name` in a process of its own.
fn child(name: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", &format!("integrity::windows::tests::{name}"), "--nocapture", "--test-threads=1"]);
    command.env(CHILD, "1").env_remove(ALLOW_DEBUGGING);
    command
}

fn is_child() -> bool {
    std::env::var_os(CHILD).is_some()
}

/// Opens the process in CHATTY_HOLD with memory access, for the test below.
#[test]
fn hold_a_handle() {
    let Ok(target) = std::env::var("CHATTY_HOLD") else { return };
    // SAFETY: a plain open; the handle stays open until this process ends.
    let handle = unsafe { OpenProcess(PROCESS_VM_READ, 0, target.parse().unwrap()) };
    assert!(!handle.is_null());
    println!("holding");
    std::thread::sleep(Duration::from_secs(30));
}

#[test]
fn a_program_that_got_a_trusted_ones_number_is_not_trusted() {
    if !is_child() {
        // In a fresh process: other tests harden theirs, and then nobody can open it.
        assert!(child("a_program_that_got_a_trusted_ones_number_is_not_trusted").status().unwrap().success());
        return;
    }
    let mut helper = child("hold_a_handle").env("CHATTY_HOLD", std::process::id().to_string()).stdout(Stdio::piped()).spawn().unwrap();
    let mut out = BufReader::new(helper.stdout.take().unwrap());
    let mut line = String::new();
    while !line.trim_end().ends_with("holding") {
        line.clear();
        assert!(out.read_line(&mut line).unwrap() > 0, "the helper ended");
    }
    let known = holders();
    let of_helper = known.iter().copied().find(|holder| holder.pid == helper.id());
    let while_known = foreign_handles(&known);
    // As if the helper had ended, and this were another program with its number.
    let earlier = |h: &Holder| Holder { started: h.started - u64::from(h.pid == helper.id()), ..*h };
    let after_reuse = foreign_handles(&known.iter().map(earlier).collect());
    let _ = helper.kill();
    let _ = helper.wait();
    assert!(of_helper.is_some_and(|h| h.started > 0), "{known:?}");
    let says = format!("(process {})", helper.id());
    assert!(!while_known.iter().any(|f| f.contains(&says)), "{while_known:?}");
    assert!(after_reuse.iter().any(|f| f.contains(&says)), "{after_reuse:?}");
}

#[test]
fn what_could_not_be_looked_into_is_said() {
    assert_eq!(memory_handle_holders().blind, None);
    assert_eq!(unseen_programs(Vec::new()), None);
    let one = unseen_programs(vec!["x\u{1b}[2J.exe".into()]).unwrap();
    assert!(one.starts_with("1 program could not") && !one.contains('\u{1b}'), "{one}");
    let names = ["svchost.exe", "b.exe", "svchost.exe", "A.exe", "c.exe", "d.exe", "e.exe"];
    let many = unseen_programs(names.map(str::to_owned).to_vec()).unwrap();
    assert!(many.starts_with("7 programs could not") && many.ends_with(": A.exe, b.exe, c.exe, d.exe, e.exe, ..."), "{many}");
}

#[test]
fn only_folders_that_an_administrator_alone_can_change_are_windows_own() {
    let own = |path| windows_own(path, r"c:\windows");
    assert!(own(r"c:\windows\system32\shell32.dll"));
    assert!(own(r"c:\windows\system32\spool\drivers\x64\3\printer.dll"));
    assert!(own(r"c:\windows\syswow64\shell32.dll"));
    assert!(own(r"c:\windows\winsxs\amd64_microsoft.windows.common-controls\comctl32.dll"));
    for path in [
        r"c:\windows\temp\x.dll",
        r"c:\windows\tasks\x.dll",
        r"c:\windows\system32\tasks\x.dll",
        r"c:\windows\system32\spool\drivers\color\x.dll",
        r"c:\windows\system32\..\temp\x.dll",
        r"c:\windows\system32x\x.dll",
        r"c:\windowsx\system32\x.dll",
        r"c:\users\me\x.dll",
    ] {
        assert!(!own(path), "{path}");
    }
}

/// Whoever starts Chatty sets its variables: none decides which folder is Windows' own.
#[test]
fn windows_folder_is_not_taken_from_a_variable() {
    if is_child() {
        assert_eq!(std::env::var("SystemRoot").unwrap(), r"C:\elsewhere");
        let folder = windows_folder().unwrap();
        assert!(folder.join("explorer.exe").is_file(), "{folder:?}");
        assert_eq!(crate::install::system32(), system32().unwrap());
        assert!(crate::install::system32().join("ntdll.dll").is_file());
        return;
    }
    let status = child("windows_folder_is_not_taken_from_a_variable").env("SystemRoot", r"C:\elsewhere").status().unwrap();
    assert!(status.success());
}

/// A DLL signed by Microsoft, from another folder than Windows' own.
#[test]
fn a_dll_from_elsewhere_is_foreign_unless_windows_is_asking() {
    use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
    if !is_child() {
        assert!(child("a_dll_from_elsewhere_is_foreign_unless_windows_is_asking").status().unwrap().success());
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let load = |name: &str| {
        let copy = dir.path().join(name);
        std::fs::copy(system32().unwrap().join(name), &copy).unwrap();
        // SAFETY: loads a copy of a small system DLL, and keeps it.
        !unsafe { LoadLibraryW(wide(copy.to_str().unwrap()).as_ptr()) }.is_null()
    };
    let known = modules().into_iter().collect();
    assert!(!only_microsoft_dlls());
    {
        // Windows does not check signatures yet: then asking excuses nothing.
        let _asking = asking_windows();
        assert!(load("version.dll"));
        assert!(new_modules(&known).iter().any(|f| f.contains("version.dll")));
    }
    let known = modules().into_iter().collect();
    let on = 1u32;
    // SAFETY: the policy is a single DWORD of flags.
    assert_ne!(unsafe { SetProcessMitigationPolicy(ProcessSignaturePolicy, (&on as *const u32).cast(), 4) }, 0);
    assert!(only_microsoft_dlls());
    let asking = asking_windows();
    // Many of Windows' DLLs are signed in a catalog, not in their file. That counts only for some folders.
    if !["msimg32.dll", "winmm.dll", "dbghelp.dll", "msvcp_win.dll", "ucrtbase.dll"].iter().any(|name| load(name)) {
        eprintln!("skipped: no DLL loads from elsewhere");
        return;
    }
    assert_eq!(new_modules(&known), [""; 0], "Windows is asking");
    drop(asking);
    assert_eq!(new_modules(&known), [""; 0], "it stays loaded");
    if load("wintrust.dll") {
        assert!(new_modules(&known).iter().any(|f| f.contains("wintrust.dll")), "nobody asks any more");
    }
}

/// Even if what was written is what was there: it shows that someone could.
#[test]
fn code_written_to_before_the_watch_began_is_noticed() {
    if !is_child() {
        assert!(child("code_written_to_before_the_watch_began_is_noticed").status().unwrap().success());
        return;
    }
    let own = |code: Vec<CodeRegion>| {
        let program = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().into_owned();
        code.into_iter().filter(|region| region.name.starts_with(&program)).collect::<Vec<_>>()
    };
    let before = own(baseline().unwrap());
    assert!(!before.is_empty() && before.iter().all(|region| region.pristine), "{before:?}");
    let at = tools_that_copy_memory_are_known as fn() as *mut u8;
    let mut was = 0;
    // SAFETY: a byte of a function that does not run now, written with what it holds, and its page set back.
    unsafe {
        assert_ne!(VirtualProtect(at.cast(), 1, PAGE_EXECUTE_READWRITE, &mut was), 0);
        at.write_volatile(at.read_volatile());
        VirtualProtect(at.cast(), 1, was, &mut was);
    }
    let after = own(baseline().unwrap());
    assert_eq!(after.iter().filter(|region| !region.pristine).count(), 1, "{after:?}");
    assert!(before.iter().zip(&after).all(|(a, b)| a.hash == b.hash));
}

/// A process in a container may only get the second.
#[test]
fn both_ways_find_the_same_modules() {
    let sorted = |list: Vec<(u64, String)>| list.into_iter().map(|(base, path)| (base, path.to_lowercase())).collect::<BTreeMap<_, _>>();
    // (another test may have one loaded in between)
    let same = (0..20).any(|_| {
        let (first, second) = (module_snapshot(), modules_by_handle());
        assert_eq!(first[0].0, second[0].0, "the program itself comes first");
        sorted(first) == sorted(second)
    });
    assert!(same, "{:?} {:?}", module_snapshot(), modules_by_handle());
}

#[test]
fn windows_shows_where_threads_started() {
    // Also in a thread that started after the last look.
    thread_starts().unwrap();
    std::thread::spawn(|| assert!(sees_threads())).join().unwrap();
    let starts = thread_starts().unwrap();
    // SAFETY: a plain number.
    let own = unsafe { GetCurrentThreadId() } as usize;
    assert!(starts.iter().any(|&(id, start)| id == own && start != Start::Hidden), "{starts:?}");
    assert!(starts.iter().all(|&(id, _)| matches!(ask_start(id), None | Some(Start::At(_)))), "asked one by one: {starts:?}");
    assert!(sees_threads() && injected_threads().is_empty());
}

/// As the one that Windows makes for Ctrl-C does, for a moment.
#[test]
fn a_process_that_started_after_the_last_look_is_seen() {
    assert!(thread_table(std::process::id(), Duration::ZERO).is_some());
    let mut started =
        std::process::Command::new("ping").args(["-n", "20", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
    let seen = thread_table(started.id(), Duration::from_secs(60)).is_some();
    started.kill().unwrap();
    started.wait().unwrap();
    assert!(seen);
}

#[test]
fn a_thread_that_goes_on_hiding_where_it_started_is_found() {
    let look = |threads: &[usize]| outside_programs(null_mut(), threads.iter().map(|&id| (id, Start::Hidden)).collect());
    let wait = || std::thread::sleep(INTERVAL / 2 + Duration::from_millis(50));
    assert!(look(&[8, 12]).is_empty() && look(&[8, 12]).is_empty(), "only just there");
    wait();
    assert!(look(&[16]).is_empty() && look(&[8]).is_empty(), "gone in between");
    wait();
    assert_eq!(look(&[8, 20]).len(), 1);
}

#[test]
fn tools_that_copy_memory_are_known() {
    for file in ["procdump64.exe", "PROCEXP64.exe", "Procmon64a.exe", "cdb.exe", "DumpIt.exe", "MRCv120.exe", "FTK Imager.exe"] {
        assert!(known_tool(file).is_some(), "{file}");
    }
    // Programs of Windows that do everyday work, and can do this too: noticed by what they open.
    for file in ["Taskmgr.exe", "rundll32.exe", "WerFault.exe"] {
        assert_eq!(known_tool(file), None);
    }
}

#[test]
fn a_table_shows_each_program_by_its_name() {
    let own = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().into_owned();
    let named = |all: Vec<(u32, Vec<String>)>, id: u32| all.into_iter().find(|(pid, _)| *pid == id).map(|(_, names)| names);
    assert_eq!(named(processes(), std::process::id()), Some(vec![own]));
    // One that starts after the last table was made is in the next look, and has its name where only names are asked for.
    let cmd = system32().unwrap().join("cmd.exe");
    let start = || Command::new(&cmd).args(["/d", "/k"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
    let mut started = start();
    let name = names_of([started.id()].iter()).remove(&started.id());
    let mut another = start();
    let seen = named(processes(), another.id());
    for child in [&mut started, &mut another] {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    assert_eq!(name.map(|name| name.to_lowercase()), Some("cmd.exe".into()));
    assert_eq!(seen.map(|names| names.concat().to_lowercase()), Some("cmd.exe".into()));
}

#[test]
fn a_table_is_whole_whatever_room_it_was_given() {
    const HANDLES: SYSTEM_INFORMATION_CLASS = 64;
    for given in [64, 4 << 20, 64 << 20] {
        let room = AtomicUsize::new(given);
        for _ in 0..2 {
            let table = Handles(system_table(HANDLES, &room).unwrap());
            assert_eq!(table.all().len(), table.0[0] as usize, "given {given}");
            assert!(table.all().iter().any(|e| e.UniqueProcessId == std::process::id() as usize), "given {given}");
        }
        let (used, room) = (handle_table().unwrap().0[0] as usize * size_of::<HandleEntry>(), room.into_inner());
        assert!((used / 2..used * 2 + (1 << 20)).contains(&room), "{room} bytes for {used}, given {given}");
    }
}

/// What each step of a look costs. Not part of the normal run:
///
///     cargo test --release --lib what_each_step_of_a_look_costs -- --ignored --nocapture
#[test]
#[ignore]
fn what_each_step_of_a_look_costs() {
    use windows_sys::Win32::System::Threading::GetCurrentThread;
    use windows_sys::Win32::System::WindowsProgramming::QueryThreadCycleTime;

    fn step(name: &str, mut run: impl FnMut()) {
        const TIMES: u32 = 40;
        let cycles = || {
            let mut cycles = 0;
            // SAFETY: a handle that is always valid, to this thread, and a number of our own.
            unsafe { QueryThreadCycleTime(GetCurrentThread(), &mut cycles) };
            cycles
        };
        run(); // (what is only set up once does not count)
        let (before, since) = (cycles(), Instant::now());
        (0..TIMES).for_each(|_| run());
        let (used, took) = (cycles() - before, since.elapsed());
        println!("{name:40} {:8.2} Mcycles {:8.2} ms", used as f64 / 1e6 / f64::from(TIMES), took.as_secs_f64() * 1e3 / f64::from(TIMES));
    }

    let code = baseline().unwrap();
    let known: HashSet<String> = modules().into_iter().collect();
    let table = handle_table().unwrap();
    // SAFETY: opened only to be found in the table, and closed by Owned.
    let me = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, std::process::id()) });
    let with_me = handle_table().unwrap();
    let mine = *with_me.all().iter().find(|e| e.UniqueProcessId == std::process::id() as usize && e.HandleValue == me.0 as usize).unwrap();
    let opens = |e: &&HandleEntry| e.ObjectTypeIndex == mine.ObjectTypeIndex && e.GrantedAccess & MEMORY_ACCESS != 0;
    let holders: HashSet<usize> = table.all().iter().filter(opens).map(|e| e.UniqueProcessId).collect();
    println!(
        "{} handles, {} of them open a process, held by {} programs; addresses are {}; {} processes; {} KiB of code",
        table.all().len(),
        table.all().iter().filter(opens).count(),
        holders.len(),
        if mine.Object.is_null() { "hidden" } else { "shown" },
        processes().len(),
        code.iter().map(|region| region.end - region.start).sum::<u64>() >> 10
    );
    step("names of tools", || drop(crate::integrity::tools::running()));
    step("  of that: the processes", || drop(processes()));
    step("handles, all of it", || drop(memory_handle_holders()));
    step("  of that: the table", || drop(handle_table()));
    let mut room = vec![0u64; size_of_val(&table.0[..]) / 8 + (1 << 16)];
    step("  the table, into memory that is there", || {
        let mut needed = 0;
        // SAFETY: at most as many bytes as the buffer has are written to it.
        unsafe { NtQuerySystemInformation(64, room.as_mut_ptr().cast(), size_of_val(&room[..]) as u32, &mut needed) };
    });
    step("the table of programs and threads", || drop(all_running()));
    step("closing our threads", crate::hardening::windows::protect_threads);
    step("where our threads started", || drop(injected_threads()));
    step("memory that no file backs", || drop(executable_unbacked_memory()));
    step("which DLLs are loaded", || drop(new_modules(&known)));
    step("the hash of the code", || drop(code.iter().filter_map(crate::integrity::changed).collect::<Vec<_>>()));
    step("the keys", || assert!(crate::locked::verify_all()));
    crate::hardware::watch(true);
    step("devices", || drop(crate::hardware::check()));
    crate::hardware::watch(false);
}
