//! The `chatty` program itself, driven through pipes as a script would:
//! two friends set up, exchange invites, one runs the relay, and they chat.

#[cfg(unix)]
mod common;
#[cfg(unix)]
#[path = "common/fake_tor.rs"]
mod fake_tor;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

const ALICE_PW: &str = "hunter2hunter2";
const BOB_PW: &str = "correcthorse";
const WAIT: Duration = Duration::from_secs(30);

fn chatty(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_chatty"));
    command.arg("--home").arg(home).env("CHATTY_NO_KEYRING", "1").env_remove("CHATTY_HOME");
    command
}

/// Run `chatty --home home args...` with `input` typed in, to the end.
fn run(home: &Path, args: &[&str], input: &str) -> Output {
    let mut child = chatty(home).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // It may be done before it reads this (it refused at once): then nobody takes it.
    if let Err(e) = child.stdin.take().unwrap().write_all(input.as_bytes()) {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    child.wait_with_output().unwrap()
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr)
}

fn invite_in(text: &str) -> String {
    let line = text.lines().rev().find(|l| l.trim().starts_with("chatty1.")).unwrap_or_else(|| panic!("no invite in {text}"));
    line.trim().to_owned()
}

fn set_up(home: &Path, name: &str, passphrase: &str) -> String {
    // username, passphrase twice, no invite code, do not host
    let output = run(home, &["setup"], &format!("{name}\n{passphrase}\n{passphrase}\n\nn\n"));
    assert!(output.status.success(), "{}", text(&output));
    invite_in(&text(&output))
}

/// A program still running, whose output is read line by line as it comes.
struct Running {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    seen: Vec<String>,
}

impl Running {
    fn start(mut command: Command) -> Running {
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let (sender, lines) = channel();
        for stream in [Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>, Box::new(child.stderr.take().unwrap())] {
            let sender = sender.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { break };
                    if sender.send(line).is_err() {
                        break;
                    }
                }
            });
        }
        Running { stdin: child.stdin.take(), child, lines, seen: vec![] }
    }

    fn type_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(format!("{line}\n").as_bytes()).unwrap();
        stdin.flush().unwrap();
    }

    /// Wait for a line containing `text`; returns it.
    fn expect(&mut self, text: &str) -> String {
        if let Some(line) = self.seen.iter().find(|l| l.contains(text)) {
            return line.clone();
        }
        let deadline = Instant::now() + WAIT;
        loop {
            match self.lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(line) => {
                    self.seen.push(line.clone());
                    if line.contains(text) {
                        return line;
                    }
                }
                Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {
                    panic!("never saw {text:?}; saw:\n{}", self.seen.join("\n"))
                }
            }
        }
    }

    /// Close its input and wait for it to end; its status.
    fn finish(&mut self) -> std::process::ExitStatus {
        self.stdin = None;
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "did not end:\n{}", self.seen.join("\n"));
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn two_friends_set_up_exchange_invites_and_chat() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob) = (dir.path().join("alice"), dir.path().join("bob"));
    set_up(&alice, "alice", ALICE_PW);
    let bob_code = set_up(&bob, "bob", BOB_PW);

    // alice runs the relay; it saves itself as her relay and prints her invite with it
    let mut serve = Command::new(env!("CARGO_BIN_EXE_chatty"));
    serve.arg("--home").arg(&alice).env("CHATTY_NO_KEYRING", "1");
    serve.args(["serve", "--name", "127.0.0.1", "--host", "127.0.0.1", "--port", "0"]);
    let mut relay = Running::start(serve);
    relay.type_line(ALICE_PW);
    relay.expect("Chatty relay 127.0.0.1 on 127.0.0.1:");
    relay.expect("Saved as your relay");
    let alice_code = invite_in(&relay.expect("chatty1."));

    // they add each other: the relay admits bob at once, without a restart
    let added = run(&alice, &["add", "--yes", &bob_code], &format!("{ALICE_PW}\n"));
    assert!(added.status.success(), "{}", text(&added));
    let added = run(&bob, &["add", "--yes", &alice_code], &format!("{BOB_PW}\n"));
    assert!(added.status.success() && text(&added).contains("Your relay is now 127.0.0.1"), "{}", text(&added));

    let mut alice_chat = Running::start({
        let mut c = chatty(&alice);
        c.arg("chat");
        c
    });
    alice_chat.type_line(ALICE_PW);
    alice_chat.expect("talking to bob");
    let mut bob_chat = Running::start({
        let mut c = chatty(&bob);
        c.arg("chat");
        c
    });
    bob_chat.type_line(BOB_PW);
    bob_chat.expect("talking to alice");

    bob_chat.type_line("hello from bob");
    let got = alice_chat.expect("bob: hello from bob");
    assert!(got.starts_with('['), "{got}"); // [HH:MM]
    alice_chat.type_line("/msg bob hi bob, ünïcode ok");
    bob_chat.expect("alice: hi bob, ünïcode ok");

    bob_chat.type_line("/quit");
    assert!(bob_chat.finish().success());
    alice_chat.type_line("/quit");
    assert!(alice_chat.finish().success());
    // the relay saw them come and go, and never a message (it cannot read them)
    assert!(!relay.seen.iter().any(|l| l.contains("hello from bob")));
}

#[test]
fn a_relay_with_another_certificate_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let alice = dir.path().join("alice");
    set_up(&alice, "alice", ALICE_PW);
    let mut serve = chatty(&alice);
    serve.args(["serve", "--name", "127.0.0.1", "--host", "127.0.0.1", "--port", "0"]);
    let mut relay = Running::start(serve);
    relay.type_line(ALICE_PW);
    let line = relay.expect("Chatty relay 127.0.0.1 on 127.0.0.1:");
    let port = line.rsplit(':').next().unwrap().split(',').next().unwrap().trim().to_owned();
    let wrong = ["00"; 32].join(":");
    let output = run(&alice, &["chat", "127.0.0.1", "--port", &port, "--fingerprint", &wrong], &format!("{ALICE_PW}\n"));
    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    let said = text(&output);
    assert!(said.contains("someone may be posing as the relay"), "{said}");
}

/// The program at a terminal, which `script` (util-linux) makes for it.
#[cfg(target_os = "linux")]
struct Terminal {
    child: Child,
    keys: ChildStdin,
    shown: Receiver<Vec<u8>>,
    seen: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl Terminal {
    fn start(home: &Path, args: &str) -> Terminal {
        let command = format!("'{}' --home '{}' {args}", env!("CARGO_BIN_EXE_chatty"), home.display());
        let mut script = Command::new("script");
        script.args(["-qec", &command, "/dev/null"]).env("CHATTY_NO_KEYRING", "1").env_remove("CHATTY_HOME");
        let mut child = script.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let (sender, shown) = channel();
        let mut stream = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            let mut part = [0; 1024];
            while let Ok(count @ 1..) = stream.read(&mut part) {
                if sender.send(part[..count].to_vec()).is_err() {
                    break;
                }
            }
        });
        Terminal { keys: child.stdin.take().unwrap(), child, shown, seen: vec![] }
    }

    fn type_keys(&mut self, keys: &str) {
        self.keys.write_all(keys.as_bytes()).unwrap();
        self.keys.flush().unwrap();
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }

    /// Wait until it shows `text`.
    fn expect(&mut self, text: &str) {
        while !self.text().contains(text) {
            let more = self.shown.recv_timeout(WAIT);
            self.seen.extend(more.unwrap_or_else(|_| panic!("no {text:?} in {}", self.text())));
        }
    }

    /// Wait until the program ends; everything it showed.
    fn finish(mut self) -> String {
        loop {
            match self.shown.recv_timeout(WAIT) {
                Ok(more) => self.seen.extend(more),
                Err(RecvTimeoutError::Disconnected) => return self.text(),
                Err(RecvTimeoutError::Timeout) => panic!("it goes on: {}", self.text()),
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn what_is_typed_ahead_of_a_question_does_not_answer_it() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob) = (dir.path().join("alice"), dir.path().join("bob"));
    set_up(&alice, "alice", ALICE_PW);
    let code = set_up(&bob, "bob", BOB_PW);
    // As a paste does that goes on after the code: a new line, and a yes.
    let mut terminal = Terminal::start(&alice, &format!("add {code}"));
    terminal.type_keys("y\ry\r");
    terminal.expect("[y/N]");
    terminal.type_keys("n\r");
    let shown = terminal.finish();
    assert!(shown.contains("contact not added"), "{shown}");
    // A yes after the question is one.
    let mut terminal = Terminal::start(&alice, &format!("add {code}"));
    terminal.expect("[y/N]");
    terminal.type_keys("y\r");
    terminal.expect("Passphrase:");
    terminal.type_keys(&format!("{ALICE_PW}\r"));
    let shown = terminal.finish();
    assert!(shown.contains("Added bob") && !shown.contains(ALICE_PW), "{shown}");
}

#[cfg(target_os = "linux")]
#[test]
fn what_alt_gr_types_is_in_your_passphrase() {
    // As Windows reports it: Control and Alt with the character.
    const TYPED: &str = "p\x1b[64;7uss w\x1b[50;7uord horse\r";
    const WHOLE: &str = "p@ss w2ord horse";
    let dir = tempfile::tempdir().unwrap();
    let (new, old) = (dir.path().join("new"), dir.path().join("old"));
    let opens = |home: &Path, passphrase: &str| run(home, &["contacts"], &format!("{passphrase}\n")).status.success();
    let mut terminal = Terminal::start(&new, "setup");
    terminal.expect("name");
    terminal.type_keys("alice\r");
    terminal.expect("Passphrase: ");
    terminal.type_keys(TYPED);
    terminal.expect("Repeat passphrase: ");
    terminal.type_keys(TYPED);
    terminal.expect("invite code");
    assert!(!terminal.text().contains("horse"), "{}", terminal.text());
    drop(terminal);
    assert!(opens(&new, WHOLE));
    // Saved without them, by an older Chatty: it opens, and is saved in full.
    set_up(&old, "alice", "pss word horse");
    let mut terminal = Terminal::start(&old, "contacts");
    terminal.expect("Passphrase: ");
    terminal.type_keys(TYPED);
    let shown = terminal.finish();
    assert!(shown.contains("No contacts yet") && shown.contains("saved in full now"), "{shown}");
    assert!(opens(&old, WHOLE) && !opens(&old, "pss word horse"));
}

#[test]
fn commands_without_an_identity_say_to_set_up() {
    let dir = tempfile::tempdir().unwrap();
    let output = run(&dir.path().join("nobody"), &["contacts"], "");
    assert_eq!(output.status.code(), Some(1));
    let said = text(&output);
    assert!(said.contains("chatty setup") && !said.contains("Caps Lock"), "{said}");
}

#[test]
fn a_wrong_passphrase_gets_a_hint() {
    let dir = tempfile::tempdir().unwrap();
    let alice = dir.path().join("alice");
    set_up(&alice, "alice", ALICE_PW);
    let output = run(&alice, &["contacts"], "ąorrect horse battery\n");
    assert_eq!(output.status.code(), Some(1));
    let said = text(&output);
    assert!(said.contains("wrong passphrase") && said.contains("Caps Lock") && said.contains("keyboard layout"), "{said}");
    assert!(said.contains("cannot be recovered"), "{said}");
}

#[cfg(unix)]
#[test]
fn files_others_could_read_are_closed_and_you_are_told() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let alice = dir.path().join("alice");
    set_up(&alice, "alice", ALICE_PW);
    let open = || std::fs::set_permissions(alice.join("identity.key"), std::fs::Permissions::from_mode(0o644)).unwrap();
    open();
    let said = text(&run(&alice, &["contacts"], &format!("{ALICE_PW}\n")));
    assert!(said.contains("warning: ") && said.contains("identity.key") && said.contains("mode 644"), "{said}");
    assert!(!text(&run(&alice, &["contacts"], &format!("{ALICE_PW}\n"))).contains("mode 644"), "it was put right");
    open();
    let said = text(&run(&alice, &["contacts"], "not the passphrase\n"));
    assert!(said.contains("mode 644") && said.contains("wrong passphrase"), "{said}");
}

#[test]
fn invite_contacts_and_remove_contact() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob) = (dir.path().join("alice"), dir.path().join("bob"));
    let alice_code = set_up(&alice, "alice", ALICE_PW);
    let bob_code = set_up(&bob, "bob", BOB_PW);
    let shown = run(&alice, &["invite"], &format!("{ALICE_PW}\n"));
    assert!(shown.status.success());
    assert_eq!(invite_in(&text(&shown)), alice_code);

    assert!(run(&alice, &["add", "--yes", &bob_code], &format!("{ALICE_PW}\n")).status.success());
    let listed = run(&alice, &["contacts"], &format!("{ALICE_PW}\n"));
    assert!(text(&listed).contains("bob"), "{}", text(&listed));
    let removed = run(&alice, &["remove-contact", "bob"], &format!("{ALICE_PW}\n"));
    assert!(removed.status.success(), "{}", text(&removed));
    let listed = run(&alice, &["contacts"], &format!("{ALICE_PW}\n"));
    assert!(!text(&listed).contains("bob"), "{}", text(&listed));
}

#[test]
fn an_inbox_code_saves_the_inbox_and_never_becomes_your_relay() {
    use chatty::invite::Invite;
    use chatty::keystore::Relay;
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob) = (dir.path().join("alice"), dir.path().join("bob"));
    set_up(&alice, "alice", ALICE_PW);
    let bob_key = Invite::decode(&set_up(&bob, "bob", BOB_PW)).unwrap().key;
    let inbox = |byte| Relay::new("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", 7878, Some([byte; 32])).unwrap();
    let code = Invite::with_inbox("bob", bob_key, inbox(1)).encode();
    assert!(code.starts_with("chatty2."));

    let added = run(&alice, &["add", "--yes", &code], &format!("{ALICE_PW}\n"));
    let said = text(&added);
    assert!(added.status.success(), "{said}");
    assert!(said.contains("Their inbox: 2gzyxa5") && said.contains("Saved bob's inbox"), "{said}");
    assert!(said.contains("once you do too"), "{said}");
    // an inbox is never taken for a relay to share
    let relay = run(&alice, &["relay"], &format!("{ALICE_PW}\n"));
    assert!(text(&relay).contains("No relay saved yet"), "{}", text(&relay));

    // a different inbox for bob is not taken without asking
    let other = Invite::with_inbox("bob", bob_key, inbox(2)).encode();
    let kept = run(&alice, &["add", "--yes", &other], &format!("{ALICE_PW}\n"));
    assert!(kept.status.success() && text(&kept).contains("Kept bob's inbox"), "{}", text(&kept));
    // removing bob forgets it: added again, it is saved anew
    assert!(run(&alice, &["remove-contact", "bob"], &format!("{ALICE_PW}\n")).status.success());
    let again = run(&alice, &["add", "--yes", &other], &format!("{ALICE_PW}\n"));
    assert!(text(&again).contains("Saved bob's inbox"), "{}", text(&again));
}

#[test]
fn help_and_version() {
    let dir = tempfile::tempdir().unwrap();
    for word in ["help", "--help", "-h"] {
        let output = run(dir.path(), &[word], "");
        assert!(output.status.success(), "{word}");
        let said = text(&output);
        assert!(said.contains("setup") && said.contains("chat") && said.contains("serve"), "{said}");
    }
    let output = run(dir.path(), &["--version"], "");
    assert!(output.status.success() && text(&output).contains(env!("CARGO_PKG_VERSION")));
    let output = run(dir.path(), &["no-such-command"], "");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
#[cfg(any(target_os = "linux", windows))]
fn guard_devices_asks_for_the_passphrase_and_remembers() {
    let dir = tempfile::tempdir().unwrap();
    set_up(dir.path(), "alice", ALICE_PW);
    let output = run(dir.path(), &["guard", "devices", "on"], "wrong passphrase\n");
    assert!(!output.status.success(), "{}", text(&output));
    let output = run(dir.path(), &["guard", "devices", "on"], &format!("{ALICE_PW}\n"));
    assert!(output.status.success() && text(&output).contains("looks at the devices"), "{}", text(&output));
    // Allowed now, and nothing was plugged in: the next command works as usual.
    let output = run(dir.path(), &["guard", "devices", "off"], &format!("{ALICE_PW}\n"));
    assert!(output.status.success() && text(&output).contains("no longer looks"), "{}", text(&output));
}

#[test]
fn guard_shows_the_protections_and_asks_before_loading() {
    let dir = tempfile::tempdir().unwrap();
    let output = run(dir.path(), &["guard"], "");
    assert!(output.status.success(), "{}", text(&output));
    let said = text(&output);
    assert!(said.contains("Kernel guard (ring 0):") && said.contains("tamper watchdog") && said.contains("identity key"), "{said}");

    // Answering no changes nothing; where the kernel cannot run it, it says so first.
    let output = run(dir.path(), &["guard", "install"], "n\n");
    let said = text(&output);
    if output.status.success() {
        assert!(
            said.contains("ring 0") && said.contains("Load Chatty's kernel guard? [y/N]") && said.contains("Nothing changed."),
            "{said}"
        );
    } else {
        assert!(said.contains("the kernel guard cannot run here"), "{said}");
    }
}

/// Answering no locks nothing.
#[test]
fn guard_lock_asks_first() {
    let dir = tempfile::tempdir().unwrap();
    let said = text(&run(dir.path(), &["guard"], ""));
    assert!(said.contains("Program file: "), "{said}");
    let said = text(&run(dir.path(), &["guard", "lock"], "n\n"));
    assert!(said.contains("only an administrator can change") && said.contains("Nothing changed."), "{said}");
}

/// By the time Chatty asks, your other programs cannot reach into it any more:
/// what an administrator gets from it is what you agreed to.
#[test]
#[cfg(target_os = "linux")]
fn guard_lock_protects_itself_before_it_asks() {
    use std::io::Read;
    let uid = Command::new("id").arg("-u").output().unwrap();
    if String::from_utf8_lossy(&uid.stdout).trim() == "0" {
        eprintln!("skipped: root can reach into every program");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let lock = |preload: &str| {
        let mut command = chatty(dir.path());
        command.args(["guard", "lock"]).env("LD_PRELOAD", preload).env("CHATTY_ALLOW_DEBUGGING", "0");
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
    };
    let mut child = lock("");
    let mut said = Vec::new();
    while !String::from_utf8_lossy(&said).contains("[y/N]") {
        let mut byte = [0];
        assert_eq!(child.stdout.as_mut().unwrap().read(&mut byte).unwrap(), 1, "it did not ask");
        said.push(byte[0]);
    }
    // What asks is a process of its own: one that opened the first one's memory in time has nothing in it.
    let parent = child.id().to_string();
    let asks = std::fs::read_dir("/proc").unwrap().filter_map(|entry| entry.ok()?.file_name().into_string().ok()).find(|pid| {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        stat.rsplit(')').next().unwrap().split_whitespace().nth(1) == Some(parent.as_str())
    });
    let asks = asks.expect("it asks from the process that was started");
    for (pid, file) in [(&parent, "mem"), (&parent, "fd"), (&asks, "mem"), (&asks, "fd")] {
        let path = format!("/proc/{pid}/{file}");
        let error = if file == "mem" { std::fs::File::open(&path).err() } else { std::fs::read_dir(&path).err() };
        assert_eq!(error.map(|e| e.kind()), Some(std::io::ErrorKind::PermissionDenied), "{path}");
    }
    child.stdin.take().unwrap().write_all(b"n\n").unwrap();
    assert!(child.wait().unwrap().success());

    let mut child = lock("/nonexistent/spy.so"); // the loader skips it, with a warning
    child.stdin.take().unwrap().write_all(b"n\n").unwrap();
    let output = child.wait_with_output().unwrap();
    let said = text(&output);
    assert!(!output.status.success() && said.contains("spy.so") && said.contains("Ask for administrator rights anyway?"), "{said}");
}

/// Windows takes the DLLs Chatty is linked with from its own folder only: fakes
/// next to chatty.exe (not even DLLs, so loading one would fail) are not looked at.
#[test]
#[cfg(all(windows, target_env = "msvc"))]
fn dlls_next_to_the_program_are_not_loaded() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("chatty.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_chatty"), &program).unwrap();
    let bytes = std::fs::read(&program).unwrap().to_ascii_lowercase();
    let linked: Vec<&str> = ["bcryptprimitives.dll", "bcrypt.dll", "crypt32.dll", "secur32.dll"]
        .into_iter()
        .filter(|name| bytes.windows(name.len()).any(|w| w == name.as_bytes()))
        .collect();
    assert!(!linked.is_empty(), "nothing to test with");
    for name in &linked {
        std::fs::write(dir.path().join(name), "not a DLL").unwrap();
    }
    let output = Command::new(&program).arg("--version").output().unwrap();
    assert!(output.status.success(), "{linked:?}: {output:?}");
}

/// An ordinary user is never made administrator silently: Chatty asks, then
/// hands over to sudo. Not to one that another program of yours could have put
/// there to learn your password.
#[test]
#[cfg(unix)]
fn guard_asks_before_it_wants_administrator_rights_and_trusts_no_sudo_of_yours() {
    let uid = Command::new("id").arg("-u").output().unwrap();
    if String::from_utf8_lossy(&uid.stdout).trim() == "0" {
        eprintln!("skipped: runs as root, so nothing to elevate");
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let sudo = dir.path().join("sudo");
    std::fs::write(&sudo, "#!/bin/sh\necho \"sudo was asked to run: $*\"\n").unwrap();
    std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Installed for one user, whose programs can all change it.
    let exe = dir.path().join("chatty");
    std::fs::copy(env!("CARGO_BIN_EXE_chatty"), &exe).unwrap();
    let remove = |answer: &[u8]| {
        let mut child = Command::new(&exe)
            .arg("--home")
            .arg(dir.path())
            .args(["guard", "remove"])
            .env("CHATTY_NO_KEYRING", "1")
            .env("PATH", dir.path()) // no other sudo: the test must not ask you for your password
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(answer).unwrap();
        text(&child.wait_with_output().unwrap())
    };
    let said = remove(b"n\n");
    assert!(said.contains("Nothing changed.") && !said.contains("administrator:"), "{said}");
    let said = remove(b"y\n");
    assert!(!said.contains("sudo was asked"), "{said}");
    // (Where everyone can write to /usr/local/bin, as on GitHub's machines, it stops before that.)
    let stopped = said.contains("/usr/local") && said.contains("can be changed by someone other than root");
    assert!(stopped || said.contains("run 'chatty guard remove --yes' as an administrator"), "{said}");
}

/// Code preloaded into Chatty could read the passphrase: it asks before unlocking.
#[test]
#[cfg(target_os = "linux")]
fn preloaded_code_is_named_before_keys_are_unlocked() {
    let dir = tempfile::tempdir().unwrap();
    set_up(dir.path(), "alice", ALICE_PW);
    let preloaded = |input: &str| {
        let mut child = chatty(dir.path())
            .arg("invite")
            .env("LD_PRELOAD", "/nonexistent/spy.so") // the loader skips it, with a warning
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    };
    let refused = preloaded("n\n");
    assert!(!refused.status.success());
    let said = text(&refused);
    assert!(said.contains("LD_PRELOAD") && said.contains("/nonexistent/spy.so") && said.contains("your keys stay locked"), "{said}");
    let agreed = preloaded(&format!("y\n{ALICE_PW}\n"));
    assert!(agreed.status.success(), "{}", text(&agreed));
    assert!(text(&agreed).contains("chatty1."));
}

#[test]
fn tor_once_on_stays_on_and_never_falls_back_to_a_direct_connection() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("alice");
    set_up(&home, "alice", ALICE_PW);
    let pass = format!("{ALICE_PW}\n");
    assert!(text(&run(&home, &["tor"], &pass)).contains("Tor is off"));

    // a port nothing listens on: Tor is "not running"
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    let on = run(&home, &["tor", "on", "--socks", &closed], &pass);
    assert!(on.status.success(), "{}", text(&on));
    assert!(text(&on).contains("nothing answers"), "{}", text(&on));
    let status = text(&run(&home, &["tor"], &pass));
    assert!(status.contains("Tor is on") && status.contains("does not answer"), "{status}");

    // a relay only Tor could find: chatting fails on Tor, not on a lookup of its own
    assert!(run(&home, &["relay", "relay.chatty-test.invalid"], &pass).status.success());
    let chat = run(&home, &["chat"], &pass);
    assert!(!chat.status.success());
    assert!(text(&chat).contains("Is Tor running?"), "{}", text(&chat));

    let off = run(&home, &["tor", "off", "--yes"], &pass);
    assert!(off.status.success() && text(&off).contains("Tor is off"), "{}", text(&off));
    assert!(text(&run(&home, &["tor"], &pass)).contains("Tor is off"));
}

/// With a real `tor` (in CI, Chatty's own; elsewhere skipped where there is none it would run. There is
/// no Tor network here, so only the set-up and this computer's side are checked).
#[test]
fn an_onion_relay_is_set_up_and_listens_on_this_computer_only() {
    let own = cfg!(target_os = "linux") && std::env::var_os("CI").is_some();
    if !own && chatty::tor_bundle::find().is_none() {
        eprintln!("there is no recent tor: skipped");
        return;
    }
    let chatty = |home: &Path| {
        #[allow(unused_mut)] // (elsewhere than on Linux)
        let mut command = chatty(home);
        #[cfg(target_os = "linux")]
        if own {
            command.env("XDG_DATA_HOME", common::data_with_tor());
        }
        command
    };
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob) = (dir.path().join("alice"), dir.path().join("bob"));
    set_up(&alice, "alice", ALICE_PW);
    set_up(&bob, "bob", BOB_PW);
    let mut host = chatty(&alice);
    let mut host = host.args(["host", "--onion"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    host.stdin.take().unwrap().write_all(format!("{ALICE_PW}\n").as_bytes()).unwrap();
    let hosted = host.wait_with_output().unwrap();
    assert!(hosted.status.success(), "{}", text(&hosted));
    let onion = text(&hosted).split_whitespace().find(|w| w.contains(".onion:")).expect("an onion address").to_owned();
    let onion = onion.split(':').next().unwrap().to_owned();
    assert_eq!(chatty::tor::check_onion(&onion), Ok(()));
    assert!(!text(&hosted).contains("router now forwards"), "nothing is opened on the router");
    let code = invite_in(&text(&hosted));

    // a friend without Tor on is told how to reach it
    let added = run(&bob, &["add", "--yes", &code], &format!("{BOB_PW}\n"));
    assert!(added.status.success() && text(&added).contains("only Tor reaches it"), "{}", text(&added));

    // serve starts Tor again, and goes on only if its keys give the same address
    let mut serve = chatty(&alice);
    serve.arg("serve");
    let mut relay = Running::start(serve);
    relay.type_line(ALICE_PW);
    relay.expect("taking connections from Tor on 127.0.0.1:");
    let line = relay.expect("Chatty relay");
    assert!(line.contains(&format!("{onion} on 127.0.0.1:7878")), "{line}");
}

/// `chatty` with a stand-in `tor` program, whose onion address is `name`'s.
#[cfg(unix)]
fn chatty_on_tor(home: &Path, name: &str, tor: &fake_tor::FakeTor, args: &[&str]) -> Command {
    let mut command = chatty(home);
    command
        .args(args)
        .env("CHATTY_TOR", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/fake-tor.sh"))
        .env("CHATTY_TEST_ONION", fake_tor::onion(name))
        .env("CHATTY_TEST_TOR", tor.folder.lock().unwrap().as_ref().unwrap())
        .env("CHATTY_TEST_SOCKS", tor.address().port().to_string());
    command
}

/// The program end to end without a relay: turn the mode on, exchange codes, chat, turn it off.
#[cfg(unix)]
#[test]
fn two_friends_chat_without_a_relay() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let tor = runtime.block_on(fake_tor::FakeTor::start());
    let network = dir.path().join("network");
    std::fs::create_dir(&network).unwrap();
    *tor.folder.lock().unwrap() = Some(network);
    let (alice, bob) = (dir.path().join("alice"), dir.path().join("bob"));

    let mut codes = vec![];
    for (home, name, passphrase) in [(&alice, "alice", ALICE_PW), (&bob, "bob", BOB_PW)] {
        set_up(home, name, passphrase);
        let mut on = Running::start(chatty_on_tor(home, name, &tor, &["direct", "on"]));
        on.type_line(passphrase);
        codes.push(on.expect("chatty2."));
        assert!(on.finish().success());
        assert!(on.seen.iter().any(|l| l.contains("Relay-free mode is on")), "{:?}", on.seen);
    }
    for (home, passphrase, code) in [(&alice, ALICE_PW, &codes[1]), (&bob, BOB_PW, &codes[0])] {
        let added = run(home, &["add", "--yes", code], &format!("{passphrase}\n"));
        assert!(added.status.success() && text(&added).contains("inbox"), "{}", text(&added));
    }

    let mut a = Running::start(chatty_on_tor(&alice, "alice", &tor, &["chat"]));
    a.type_line(ALICE_PW);
    a.expect("chatting without a relay");
    let mut b = Running::start(chatty_on_tor(&bob, "bob", &tor, &["chat"]));
    b.type_line(BOB_PW);
    a.expect("bob is online");
    b.expect("alice is online");
    a.type_line("hi bob, no relay");
    b.expect("alice: hi bob, no relay");
    b.type_line("hi alice");
    a.expect("bob: hi alice");
    a.type_line("/contacts");
    assert!(a.expect("  bob  ").ends_with("  online"));
    b.type_line("/quit");
    assert!(b.finish().success());
    a.expect("bob went offline");
    a.type_line("/quit");
    assert!(a.finish().success());
    assert!(tor.asked.lock().unwrap().iter().all(|name| name.ends_with(".onion")));

    // off: only after a yes, and back on it is the same address
    let pass = format!("{ALICE_PW}\n");
    assert!(!run(&alice, &["direct", "off"], &format!("{pass}no\n")).status.success());
    assert!(text(&run(&alice, &["direct"], &pass)).contains("Relay-free mode is on"));
    assert!(run(&alice, &["direct", "off", "--yes"], &pass).status.success());
    assert!(text(&run(&alice, &["direct"], &pass)).contains("Relay-free mode is off"));
    assert!(text(&run(&alice, &["invite"], &pass)).contains("chatty1."));
    let mut on = Running::start(chatty_on_tor(&alice, "alice", &tor, &["direct", "on"]));
    on.type_line(ALICE_PW);
    assert_eq!(on.expect("chatty2."), codes[0]);
    assert!(on.finish().success());
}

/// An onion relay whose certificate is another address's, or gone: it is never
/// started with that one, and never becomes a relay at this computer's IP address.
#[cfg(unix)]
#[test]
fn an_onion_relay_without_its_own_certificate_waits_for_a_new_one() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let tor = runtime.block_on(fake_tor::FakeTor::start());
    let network = dir.path().join("network");
    std::fs::create_dir(&network).unwrap();
    *tor.folder.lock().unwrap() = Some(network);
    let (home, pass) = (dir.path().join("alice"), format!("{ALICE_PW}\n"));
    set_up(&home, "alice", ALICE_PW);
    let host = || {
        let mut host = Running::start(chatty_on_tor(&home, "alice", &tor, &["host", "--onion"]));
        host.type_line(ALICE_PW);
        let code = host.expect("chatty1.");
        assert!(host.finish().success());
        code
    };
    let first = host();
    assert_eq!(host(), first, "the same address and certificate");

    // As an older version left a relay that had an IP address before: one certificate for both.
    let relay = home.join("relay");
    for entry in std::fs::read_dir(&relay).unwrap() {
        let path = entry.unwrap().path();
        if let Some(kind) = path.extension() {
            std::fs::rename(&path, relay.join("relay").with_extension(kind)).unwrap();
        }
    }
    for command in ["serve", "chat"] {
        let refused = run(&home, &[command], &pass);
        assert!(!refused.status.success());
        assert!(text(&refused).contains("chatty host --onion"), "{command}: {}", text(&refused));
        assert!(!text(&refused).contains("Looking for your address"), "{command}: {}", text(&refused));
    }
    let second = host();
    assert_ne!(second, first, "a new certificate");

    // Gone altogether: told, and set up again only as an onion service.
    for entry in std::fs::read_dir(&relay).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some() {
            std::fs::remove_file(path).unwrap();
        }
    }
    let refused = run(&home, &["serve"], &pass);
    assert!(!refused.status.success());
    assert!(text(&refused).contains("--onion") && !text(&refused).contains("Looking for your address"), "{}", text(&refused));
    let mut serve = Running::start(chatty_on_tor(&home, "alice", &tor, &["serve", "--onion", "--port", "17878"]));
    serve.type_line(ALICE_PW);
    assert!(serve.expect("Your relay:").contains(&fake_tor::onion("alice")));
}

/// Tampering ends Chatty without its usual clean-up. The Tor it started must end
/// with it all the same, or your onion address would stay up without you.
#[cfg(target_os = "linux")]
#[test]
fn tor_ends_when_tampering_stops_chatty() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let tor = runtime.block_on(fake_tor::FakeTor::start());
    let network = dir.path().join("network");
    std::fs::create_dir(&network).unwrap();
    *tor.folder.lock().unwrap() = Some(network);
    let home = dir.path().join("alice");
    set_up(&home, "alice", ALICE_PW);
    // Listed only for this Chatty, so no other one running now reacts to it.
    let name = format!("cttor{}", std::process::id() % 100_000);
    let mut command = chatty_on_tor(&home, "alice", &tor, &["serve", "--onion", "--port", "17879"]);
    command.env("CHATTY_EXTRA_KNOWN_TOOLS", &name).env_remove("CHATTY_ALLOW_DEBUGGING");
    let mut serve = Running::start(command);
    serve.type_line(ALICE_PW);
    serve.expect("Your relay:");

    let parent = |pid: &str| {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after_name = stat.rsplit_once(')')?.1; // state, parent, ...
        let mut fields = after_name.split_whitespace();
        (fields.next()? != "Z").then(|| fields.next().map(str::to_owned))?
    };
    let chatty = serve.child.id().to_string();
    let its_children = || -> Vec<String> {
        let processes = std::fs::read_dir("/proc").unwrap().flatten().map(|entry| entry.file_name().to_string_lossy().into_owned());
        processes.filter(|pid| parent(pid).as_ref() == Some(&chatty)).collect()
    };
    // The Tor that made the address has ended by now; the one for the relay starts next.
    let asked = Instant::now();
    let mut children = its_children();
    while children.is_empty() {
        assert!(asked.elapsed() < WAIT, "its Tor never ran");
        std::thread::sleep(Duration::from_millis(20));
        children = its_children();
    }

    // Any program will do: only its name counts.
    let tool = dir.path().join(&name);
    std::fs::copy("/bin/sleep", &tool).unwrap();
    let mut tool = Command::new("/bin/sh").arg("-c").arg(format!("exec '{}' 30", tool.display())).spawn().unwrap();
    let status = serve.finish();
    let _ = tool.kill();
    let _ = tool.wait();
    assert_eq!(status.code(), Some(70), "{}", serve.seen.join("\n"));
    // Without Chatty's help it would go on for up to 15 seconds.
    let asked = Instant::now();
    while children.iter().any(|pid| parent(pid).is_some()) {
        assert!(asked.elapsed() < Duration::from_secs(3), "Tor goes on without Chatty");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[test]
fn relay_free_mode_without_tor_installed_says_so_and_stays_off() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("alice");
    set_up(&home, "alice", ALICE_PW);
    let mut command = chatty(&home);
    command.args(["direct", "on"]).env("CHATTY_TOR", dir.path().join("no-such-tor"));
    let mut on = Running::start(command);
    on.type_line(ALICE_PW);
    on.expect("Tor is not installed");
    assert!(!on.finish().success());
    assert!(text(&run(&home, &["direct"], &format!("{ALICE_PW}\n"))).contains("Relay-free mode is off"));
}

/// Microsoft's C++ runtime is a separate installation that not every computer has:
/// a program that asks for it doesn't start there. (.cargo/config.toml builds it in.)
#[cfg(windows)]
#[test]
fn chatty_does_not_need_microsofts_cpp_runtime() {
    let program = std::fs::read(env!("CARGO_BIN_EXE_chatty")).unwrap();
    let asks_for = |library: &str| program.windows(library.len()).any(|bytes| bytes.eq_ignore_ascii_case(library.as_bytes()));
    assert!(asks_for("kernel32.dll"), "the names of the libraries are there to be read");
    assert!(!asks_for("vcruntime140.dll"));
}

#[test]
fn a_missing_key_is_told_before_any_question_and_the_contact_list_stays() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob) = (dir.path().join("alice"), dir.path().join("bob"));
    set_up(&alice, "alice", ALICE_PW);
    let code = set_up(&bob, "bob", "another long passphrase");
    assert!(run(&alice, &["add", "--yes", &code], &format!("{ALICE_PW}\n")).status.success());
    let (key, list) = (alice.join("identity.key"), alice.join("store.json"));
    let (saved_key, saved_list) = (std::fs::read(&key).unwrap(), std::fs::read(&list).unwrap());
    std::fs::remove_file(&key).unwrap();
    for command in [&[][..], &["setup"], &["contacts"], &["reanchor"], &["serve"]] {
        let output = run(&alice, command, "");
        let said = text(&output);
        assert_eq!(output.status.code(), Some(1), "{command:?}: {said}");
        assert!(said.contains("identity.key is missing") && said.contains("backup"), "{command:?}: {said}");
        assert!(!said.contains("username") && !said.contains("Passphrase"), "{command:?}: {said}");
    }
    assert!(std::fs::read(&list).unwrap() == saved_list);
    std::fs::write(&key, saved_key).unwrap();
    assert!(text(&run(&alice, &["contacts"], &format!("{ALICE_PW}\n"))).contains("bob"));
}

#[test]
fn reanchor_shows_what_an_old_list_changes_before_it_asks() {
    let dir = tempfile::tempdir().unwrap();
    let (alice, bob) = (dir.path().join("alice"), dir.path().join("bob"));
    set_up(&alice, "alice", ALICE_PW);
    let code = set_up(&bob, "bob", "another long passphrase");
    assert!(run(&alice, &["add", "--yes", &code], &format!("{ALICE_PW}\n")).status.success());
    let list = alice.join("store.json");
    let old = std::fs::read(&list).unwrap();
    assert!(run(&alice, &["remove-contact", "bob"], &format!("{ALICE_PW}\n")).status.success());
    std::fs::write(&list, &old).unwrap();
    // no, or no answer: nothing is changed
    for answer in ["n\n", ""] {
        let output = run(&alice, &["reanchor"], &format!("{ALICE_PW}\n{answer}"));
        let said = text(&output);
        assert!(!output.status.success() && !said.contains("trusted again"), "{said}");
        let (shown, asked) = (said.find("bob is a contact again").unwrap(), said.find("Trust the contacts, groups").unwrap());
        assert!(shown < asked, "{said}");
        assert!(std::fs::read(&list).unwrap() == old);
    }
    let said = text(&run(&alice, &["reanchor"], &format!("{ALICE_PW}\ny\n")));
    assert!(said.contains("store.json is trusted again. Contacts: bob"), "{said}");
}
