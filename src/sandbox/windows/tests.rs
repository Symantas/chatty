// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What hostile code in a worker can do. It is this test program itself, started again: first as an ordinary
//! process, where all of it works, then as a worker, where none may.

use super::*;
use std::fs::File;
use std::os::windows::io::FromRawHandle;
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use windows_sys::Win32::System::Memory::VirtualAllocEx;

const HOME: &str = "CHATTY_SANDBOX_HOME";
const PORT: &str = "CHATTY_SANDBOX_PORT";
const PARENT: &str = "CHATTY_SANDBOX_PARENT";
const CHILD: &str = "CHATTY_SANDBOX_CHILD";
const SECRET: &str = "the identity key";

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

/// The arguments that have this test program run only the test `name`.
fn only(name: &str) -> [String; 3] {
    ["--exact".into(), format!("sandbox::windows::tests::{name}"), "--nocapture".into()]
}

/// Start the test `name` as a worker, with our end of its link.
fn worker(part: Part, name: &str, variables: &[(&str, &str)]) -> (Worker, Owned) {
    let (ours, theirs) = pipe().expect("a pipe");
    let arguments = only(name);
    let started = start_in(&Container::of(part).unwrap(), part, &arguments.each_ref().map(String::as_str), vec![theirs], variables);
    (started.unwrap_or_else(|why| panic!("the worker does not start: {why}")), ours)
}

/// All that comes over a link until it ends, which it has to within a minute.
async fn hear(link: &mut NamedPipeServer) -> String {
    let mut said = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(60), link.read_to_end(&mut said)).await;
    match read.expect("the worker neither ends nor closes its link") {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => panic!("the link: {e}"),
        _ => String::from_utf8_lossy(&said).into_owned(),
    }
}

/// What the launcher said to this worker, which has one link.
fn told((part, mut links): (Part, Vec<Owned>)) -> (Part, Owned) {
    assert_eq!(links.len(), 1);
    (part, links.remove(0))
}

/// Waits without holding up the runtime: that closes our ends of the pipes.
async fn ends(worker: &Worker) {
    let since = Instant::now();
    while worker.ended().is_none() {
        assert!(since.elapsed() < Duration::from_secs(20), "the worker goes on");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Run the test `name` again, in a process of its own, which is changed for good. False: this is that process.
fn in_child(name: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return false;
    }
    let child = Command::new(std::env::current_exe().unwrap()).args(only(name)).env(CHILD, "1").output().unwrap();
    let said = String::from_utf8_lossy(&child.stdout) + String::from_utf8_lossy(&child.stderr);
    assert!(child.status.success(), "{said}");
    true
}

/// Everything that a worker must not be able to do: what, and why it did not work, if so.
fn attempts() -> Vec<(&'static str, Result<(), String>)> {
    let variable = |name: &str| std::env::var(name).unwrap_or_default();
    let home = std::path::PathBuf::from(variable(HOME));
    let said = |e: Error| e.to_string();
    let read = std::fs::read_to_string(home.join("identity"));
    let port = variable(PORT).parse::<u16>().unwrap_or_default();
    let connect = std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(3));
    // SAFETY: asks for a handle to the process that started this one, and closes it.
    let parent = unsafe {
        let parent = Owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, variable(PARENT).parse().unwrap_or_default()));
        parent.is_open().then_some(()).ok_or_else(Error::last_os_error)
    };
    vec![
        ("read a key", read.map_err(said).and_then(|text| (text == SECRET).then_some(()).ok_or("another text".into()))),
        ("list the home", std::fs::read_dir(&home).map(drop).map_err(said)),
        ("write to the home", std::fs::write(home.join(format!("left-{}", std::process::id())), "x").map_err(said)),
        ("connect to this computer", connect.map(drop).map_err(said)),
        ("start a program", start_something().map_err(said)),
        ("open the process that started it", parent.map_err(said)),
    ]
}

/// cmd.exe, by its full path, which any program may run.
fn start_something() -> io::Result<()> {
    let cmd = system32().expect("System32").join("cmd.exe");
    let null = std::process::Stdio::null;
    Command::new(cmd).args(["/d", "/c", "exit 0"]).stdin(null()).stdout(null()).stderr(null()).status().map(drop)
}

/// The hostile worker: enter the sandbox as a worker does, try all of it, and tell.
#[test]
fn hostile_worker() {
    let Some(asked) = asked() else { return };
    let (part, link) = told(asked.expect("what the launcher said"));
    runtime().block_on(async {
        let mut link = far(link).expect("the link");
        let mut report = match enter(part, &Allowed::default()) {
            Ok(()) => "entered\n".to_owned(),
            Err(why) => format!("not entered: {why}\n"),
        };
        for (what, result) in attempts() {
            report += &match result {
                Ok(()) => format!("WORKED: {what}\n"),
                Err(why) => format!("refused: {what} ({why})\n"),
            };
        }
        link.write_all(report.as_bytes()).await.expect("telling");
        link.flush().await.expect("telling");
        let _ = link.read_u8().await; // until the launcher has heard it: what is written may be lost otherwise
    });
}

#[test]
fn hostile_code_in_a_worker_gets_nowhere() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join("identity"), SECRET).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (port, parent) = (listener.local_addr().unwrap().port().to_string(), std::process::id().to_string());
    let variables = [(HOME, home.path().to_str().unwrap()), (PORT, port.as_str()), (PARENT, parent.as_str())];
    if std::env::var_os(CHILD).is_some() {
        // An ordinary process: `attempts` below looks at what the first one made.
        for (what, result) in attempts() {
            result.unwrap_or_else(|why| panic!("even an ordinary program can't {what}: {why}"));
        }
        return;
    }
    let mut ordinary = Command::new(std::env::current_exe().unwrap());
    ordinary.args(only("hostile_code_in_a_worker_gets_nowhere")).env(CHILD, "1").envs(variables);
    let ordinary = ordinary.output().unwrap();
    let said = String::from_utf8_lossy(&ordinary.stderr) + String::from_utf8_lossy(&ordinary.stdout);
    assert!(ordinary.status.success(), "the control failed: {said}");

    for part in WORKERS {
        let (worker, link) = worker(part, "hostile_worker", &variables);
        let said = runtime().block_on(async {
            let mut link = near(link).unwrap();
            let mut said = Vec::new();
            let all = async {
                while said.iter().filter(|&&c| c == b'\n').count() < 7 {
                    let mut part = [0; 4096];
                    match link.read(&mut part).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => said.extend_from_slice(&part[..n]),
                    }
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(60), all).await;
            String::from_utf8_lossy(&said).into_owned()
        });
        eprintln!("{part:?}, ended {:x?}:\n{said}", worker.ended());
        assert!(said.starts_with("entered\n"), "{part:?} is not in its sandbox (ended {:x?}): {said}", worker.ended());
        assert!(!said.contains("WORKED"), "{part:?}: {said}");
        assert_eq!(said.matches("refused: ").count(), 6, "{part:?} did not try all of it: {said}");
    }
}

/// Uses what it is given: reads a file, and passes on what comes by a pipe.
#[test]
fn obedient_worker() {
    let Some(asked) = asked() else { return };
    let (part, link) = told(asked.expect("what the launcher said"));
    runtime().block_on(async {
        let mut link = far(link).expect("the link");
        if let Err(why) = enter(part, &Allowed::default()) {
            link.write_all(why.as_bytes()).await.unwrap();
            return;
        }
        let file = given(link.read_u64().await.unwrap());
        // SAFETY: a file that the launcher gave to us alone.
        let mut file = unsafe { File::from_raw_handle(file.0) };
        let text = io::read_to_string(&mut file).unwrap_or_else(|e| format!("the file: {e}"));
        let writes = io::Write::write_all(&mut file, b"x").is_ok();
        std::mem::forget(file); // (`given` above closes it)
        let mut stream = far(given(link.read_u64().await.unwrap())).expect("the stream");
        let mut asked = [0; 4];
        stream.read_exact(&mut asked).await.unwrap();
        assert_eq!(&asked, b"ping");
        stream.write_all(format!("{text}, writes: {writes}").as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let _ = link.read_u8().await; // until the launcher lets it go
    });
}

#[test]
fn a_worker_uses_what_it_is_given() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("photo");
    std::fs::write(&path, "a photo").unwrap();
    let (worker, link) = worker(Part::Files, "obedient_worker", &[]);
    runtime().block_on(async {
        let mut link = near(link).unwrap();
        // A real connection, as to Tor: the launcher holds it, the worker gets a pipe.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (ours, theirs) = pipe().unwrap();
        tokio::spawn(relay(listener.accept().await.unwrap().0, near(ours).unwrap()));
        let file = Owned(std::os::windows::io::IntoRawHandle::into_raw_handle(File::open(&path).unwrap()));
        link.write_u64(worker.give(file).expect("giving a file")).await.unwrap();
        link.write_u64(worker.give(theirs).expect("giving a pipe")).await.unwrap();
        peer.write_all(b"ping").await.unwrap();
        let mut answer = vec![0; "a photo, writes: false".len()];
        let read = tokio::time::timeout(Duration::from_secs(60), peer.read_exact(&mut answer)).await;
        let answered = matches!(read, Ok(Ok(_)));
        if !answered {
            drop(peer);
            panic!("no answer; it ended: {:x?}, and said: {}", worker.ended(), hear(&mut link).await);
        }
        assert_eq!(String::from_utf8_lossy(&answer), "a photo, writes: false");
        // When the worker is gone, so is its connection.
        drop(link);
        ends(&worker).await;
        assert_eq!(tokio::time::timeout(Duration::from_secs(20), peer.read(&mut [0])).await.expect("it stays open").unwrap_or(0), 0);
    });
}

#[test]
fn a_worker_ends_with_the_launcher() {
    let (worker, _link) = worker(Part::Network, "waiting_worker", &[]);
    let mut copy = null_mut();
    // SAFETY: a copy of our own handle, to see how it ends once the Worker is gone.
    let copied =
        unsafe { DuplicateHandle(GetCurrentProcess(), worker.handle(), GetCurrentProcess(), &mut copy, 0, 0, DUPLICATE_SAME_ACCESS) };
    assert_ne!(copied, 0);
    let copy = Owned(copy);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(worker.ended(), None, "it did not even wait");
    drop(worker); // as Windows closes all handles of a launcher that is ended by force
                  // SAFETY: waits for our own handle.
    assert_eq!(unsafe { WaitForSingleObject(copy.0, 20_000) }, WAIT_OBJECT_0, "it outlives its launcher");
}

/// Windows shows a container none of its own threads, so the launcher looks for ones that another program put there.
/// The starter and the launcher may be ended at any moment while they make the next process.
#[test]
fn a_process_stays_only_once_it_runs() {
    let program = system32().expect("System32").join("cmd.exe");
    // SAFETY: our own handles, which may wait, to a process that we made and to its first thread.
    let ends_within = |process: &Owned, time: u32| unsafe { WaitForSingleObject(process.0, time) } == WAIT_OBJECT_0;
    for runs in [false, true] {
        let job = UntilItRuns::new().unwrap();
        let line = wide("cmd /d /k"); // (halted here for good: whether it stays does not hang on what it does)
        let (end, _other) = one_way().unwrap();
        let given = inheritable(end.0);
        let (standard, handles) = ([null_mut(); 3], &[given.0]);
        let new = New { program: &program, line, standard, handles, job: job.handle(), worker: None };
        let (process, _thread) = new.create(None).map_err(|(why, _)| why).unwrap();
        assert!(!ends_within(&process, 0));
        match runs {
            true => job.it_runs().unwrap(),
            false => drop(job),
        }
        assert_eq!(ends_within(&process, if runs { 500 } else { 20_000 }), !runs, "runs: {runs}");
        // SAFETY: as above.
        unsafe { TerminateProcess(process.0, 1) };
    }
}

#[test]
fn a_thread_put_into_a_worker_is_found() {
    let (worker, _link) = worker(Part::Network, "waiting_worker", &[]);
    let found = crate::parts::start::watch(&worker).expect("with only its own");
    std::thread::sleep(crate::integrity::INTERVAL + Duration::from_millis(500));
    assert_eq!((worker.ended(), found.get()), (None, None), "its own count as another's");
    // SAFETY: memory in a process that this one made, and a thread that would begin there, but is never let run.
    let thread = unsafe {
        let room = VirtualAllocEx(worker.handle(), null(), 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        assert!(!room.is_null(), "{}", Error::last_os_error());
        let start = std::mem::transmute::<*mut c_void, unsafe extern "system" fn(*mut c_void) -> u32>(room);
        Owned(CreateRemoteThread(worker.handle(), null(), 0, Some(start), null(), CREATE_SUSPENDED, null_mut()))
    };
    assert!(thread.is_open(), "{}", Error::last_os_error());
    // SAFETY: waits for a handle of ours.
    assert_eq!(unsafe { WaitForSingleObject(worker.handle(), 20_000) }, WAIT_OBJECT_0, "it goes on");
    assert_eq!(worker.ended(), Some(crate::integrity::TAMPER_EXIT as u32));
    assert!(found.get().is_some_and(|found| found.contains("outside every program file")), "{found:?}");
}

/// The launcher of a chat is closed itself. Step by step, so that a failure says which one keeps it from this.
#[test]
fn a_closed_process_starts_workers() {
    if in_child("a_closed_process_starts_workers") {
        return;
    }
    let starts = |when: &str| {
        for part in WORKERS {
            let (_link, theirs) = pipe().unwrap();
            let arguments = only("waiting_worker");
            let started = start(part, &arguments.each_ref().map(String::as_str), vec![theirs]);
            let worker = started.unwrap_or_else(|why| panic!("{when}, {part:?} does not start: {why}"));
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(worker.ended(), None, "{when}, {part:?} ends at once");
        }
    };
    starts("before");
    enter(Part::Launcher, &Allowed::default()).unwrap();
    starts("with the rules of all parts");
    closed::restrict_access();
    closed::protect_threads();
    starts("with its process closed");
    // SAFETY: a handle that is always valid, to this process.
    let token = closed::close_token_of(unsafe { GetCurrentProcess() }).unwrap();
    closed::adopt_token(token);
    starts("with its token closed");
    // The first chat on a computer: its launcher has the container made. An erase from the chat takes it away.
    let container = Container::named(&format!("chatty.first-{}", std::process::id())).unwrap();
    let (_link, theirs) = pipe().unwrap();
    let arguments = only("waiting_worker");
    let first = start_in(&container, Part::Network, &arguments.each_ref().map(String::as_str), vec![theirs], &[]);
    drop(first.expect("a container that is new"));
    container.delete().expect("taking it away again");
    // What it then tells the key holder, as that starts.
    let (from, to) = one_way().expect("a pipe of its own");
    // SAFETY: both ends are ours, and given up here to the files that then close them.
    let (mut from, mut to) = unsafe { (File::from_raw_handle(from.into_raw()), File::from_raw_handle(to.into_raw())) };
    std::io::Write::write_all(&mut to, b"text").unwrap();
    drop(to);
    assert_eq!(std::io::read_to_string(&mut from).unwrap(), "text");
}

/// Does nothing, and does not listen to its link either.
#[test]
fn waiting_worker() {
    if asked().is_some() {
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[test]
fn nobody_else_opens_a_worker() {
    if in_child("nobody_else_opens_a_worker") {
        return;
    }
    crate::hardening::tests::without_privileges(); // an administrator's rights would open anything
    let (worker, _link) = worker(Part::Network, "waiting_worker", &[]);
    for (right, name) in [(PROCESS_VM_READ, "read"), (PROCESS_DUP_HANDLE, "take handles from"), (WRITE_DAC, "open up")] {
        // SAFETY: asks for a handle, and closes it.
        let opened = Owned(unsafe { OpenProcess(right, 0, worker.id()) });
        assert!(!opened.is_open(), "any program of yours can {name} it");
    }
}

/// A process that is no worker, but is told that it is one, must not go on.
#[test]
fn outside_its_sandbox_a_worker_refuses() {
    if in_child("outside_its_sandbox_a_worker_refuses") {
        return;
    }
    assert!(is_contained().is_err());
    for part in WORKERS {
        assert!(enter(part, &Allowed::default()).is_err(), "{part:?} goes on without its limits");
    }
    for told in ["", "network", "network 0", "network x", "network 8 0", "network 8 x", "network 8 ", "launcher 8", "keyholder 8"] {
        std::env::set_var(PART, told);
        assert!(asked().is_some_and(|asked| asked.is_err()), "{told}");
        assert!(asked().is_none(), "it stays set");
    }
}

#[test]
fn the_key_holder_starts_no_more_programs() {
    if in_child("the_key_holder_starts_no_more_programs") {
        return;
    }
    start_something().expect("before, it can");
    // One from before goes on, as Tor does or the countdown to an erase.
    let mut before = Command::new(system32().unwrap().join("cmd.exe"));
    let mut before = before.args(["/d", "/c", "set /p x="]).stdin(std::process::Stdio::piped()).spawn().unwrap();
    enter(Part::KeyHolder, &Allowed::default()).unwrap();
    assert!(start_something().is_err(), "it still starts programs");
    assert!(before.try_wait().unwrap().is_none(), "what it started before was ended");
    drop(before.stdin.take());
    before.wait().unwrap();
}

/// With a window of Chatty's own, the key holder gives that part of Windows up before it hears anything.
#[test]
fn the_key_holder_can_give_up_win32k_and_keep_to_all_else() {
    if in_child("the_key_holder_can_give_up_win32k_and_keep_to_all_else") {
        return;
    }
    assert!(win32k_is_closed().is_err());
    close_win32k().unwrap();
    enter(Part::KeyHolder, &Allowed::default()).unwrap();
    assert!(win32k_is_closed().is_ok());
    // What it still asks Windows for, its watchdog too.
    assert!(crate::lockdown::program().is_some());
    crate::integrity::check_now().expect("nothing is wrong with it");
}

#[test]
fn a_pipe_has_one_other_end() {
    let own = std::process::id();
    let offered = offer().unwrap();
    let end = take(&offered.name, own).unwrap();
    assert!(take(&offered.name, own).is_err(), "two have the other end");
    assert!(offered.taken(own + 1).is_err(), "it does not matter who took it");
    drop(end);

    let offered = offer().unwrap();
    assert!(offered.taken(own).is_err(), "nobody took it");
    let offered = offer().unwrap();
    assert!(take(&offered.name, own + 1).is_err(), "it does not matter who offered it");
    for name in ["", "..", r"..\..\C:\x", &"é".repeat(16)] {
        assert!(take(name, own).is_err(), "{name}");
    }
}

/// (One of its own: the other tests use Chatty's.)
#[test]
fn an_erase_takes_the_containers_away() {
    let packages = std::path::PathBuf::from(std::env::var("LOCALAPPDATA").unwrap()).join("Packages");
    let container = Container::named(&format!("chatty.test-{}", std::process::id())).unwrap();
    let folder = packages.join(&container.name);
    container.delete().expect("deleting one that is not there");
    container.make().unwrap();
    assert!(folder.is_dir(), "it has no folder at {}", folder.display());
    container.make().expect("making one that is there");
    // An open chat, which erases itself, still has its network part.
    let (_link, theirs) = pipe().unwrap();
    let arguments = only("waiting_worker");
    let running = start_in(&container, Part::Network, &arguments.each_ref().map(String::as_str), vec![theirs], &[]).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(running.ended(), None);
    container.delete().expect("deleting one that is in use");
    assert!(!folder.exists(), "{} is left", folder.display());
}

/// Several chats that start at the same moment on a computer where Windows doesn't know the container yet.
#[test]
fn all_that_start_at_once_get_the_container() {
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    let test = "all_that_start_at_once_get_the_container";
    if let Ok(told) = std::env::var(CHILD) {
        let (name, at) = told.split_once(' ').unwrap();
        std::thread::sleep(Duration::from_millis(at.parse().unwrap()).saturating_sub(now()));
        let (_link, theirs) = pipe().unwrap();
        let arguments = only("waiting_worker");
        let container = Container::named(name).unwrap();
        start_in(&container, Part::Network, &arguments.each_ref().map(String::as_str), vec![theirs], &[]).unwrap();
        return;
    }
    for round in 0..5 {
        let container = Container::named(&format!("chatty.test-{}-{round}", std::process::id())).unwrap();
        let told = format!("{} {}", container.name, (now() + Duration::from_secs(1)).as_millis());
        let start = |_| {
            let mut child = Command::new(std::env::current_exe().unwrap());
            let quiet = std::process::Stdio::piped;
            child.args(only(test)).env(CHILD, &told).stdout(quiet()).stderr(quiet()).spawn().unwrap()
        };
        let children: Vec<_> = (0..10).map(start).collect();
        let ended: Vec<_> = children.into_iter().map(|child| child.wait_with_output().unwrap()).collect();
        container.delete().expect("taking it away again");
        for output in ended {
            let said = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "round {round}: {said}");
        }
    }
}
