// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The `chatty` program itself, driven through pipes as a script would:
//! two friends set up, exchange invites, and chat over a stand-in for Tor.

#[cfg(unix)]
mod common;
#[cfg(unix)]
#[path = "common/fake_tor.rs"]
mod fake_tor;
#[path = "common/program.rs"]
mod program;

use std::io::Write;
use std::path::Path;
#[cfg(any(unix, target_env = "msvc"))]
use std::process::Command;
use std::process::{Output, Stdio};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use chatty::tor_auth::base32;
use program::*;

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
    let mut terminal = Terminal::set_up(&new);
    terminal.expect("for another): ");
    terminal.type_keys("alice\r");
    terminal.expect("Passphrase: ");
    terminal.seen.clear(); // (the name that it proposed can have a horse in it, too)
    terminal.type_keys(TYPED);
    terminal.expect("Repeat passphrase: ");
    terminal.type_keys(TYPED);
    terminal.expect("Created your identity");
    assert!(!terminal.text().contains("horse"), "{}", terminal.text());
    drop(terminal);
    std::fs::remove_file(new.join("not-watching")).unwrap(); // (with it, Chatty asks first)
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
    set_up(&alice, "alice", ALICE_PW);
    let bob_code = set_up(&bob, "bob", BOB_PW);
    let shown = run(&alice, &["invite"], &format!("{ALICE_PW}\n"));
    assert!(!shown.status.success() && text(&shown).contains("chatty direct on"), "no address yet: {}", text(&shown));

    assert!(run(&alice, &["add", "--yes", &bob_code], &format!("{ALICE_PW}\n")).status.success());
    let listed = run(&alice, &["contacts"], &format!("{ALICE_PW}\n"));
    assert!(text(&listed).contains("bob"), "{}", text(&listed));
    let removed = run(&alice, &["remove-contact", "bob"], &format!("{ALICE_PW}\n"));
    assert!(removed.status.success(), "{}", text(&removed));
    let listed = run(&alice, &["contacts"], &format!("{ALICE_PW}\n"));
    assert!(!text(&listed).contains("bob"), "{}", text(&listed));
}

#[test]
fn an_invite_saves_the_inbox_and_a_forged_or_older_one_is_refused() {
    use chatty::crypto::Identity;
    use chatty::invite::Invite;
    use chatty::keystore::Relay;
    let dir = tempfile::tempdir().unwrap();
    let alice = dir.path().join("alice");
    set_up(&alice, "alice", ALICE_PW);
    let bob = Identity::generate();
    let inbox = |byte| Relay::new("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", 7878, Some([byte; 32])).unwrap();
    let real = Invite::new("bob", &bob, inbox(1), client(1));
    let code = real.encode();
    assert!(code.starts_with("chatty3."));

    // Changed on its way: refused before anything is asked, or saved.
    let mut forged = real;
    forged.inbox = inbox(9);
    let refused = run(&alice, &["add", "--yes", &forged.encode()], &format!("{ALICE_PW}\n"));
    assert!(!refused.status.success() && text(&refused).contains("signature does not match"), "{}", text(&refused));
    assert!(text(&run(&alice, &["contacts"], &format!("{ALICE_PW}\n"))).contains("No contacts yet"));

    let added = run(&alice, &["add", "--yes", &code], &format!("{ALICE_PW}\n"));
    let said = text(&added);
    assert!(added.status.success(), "{said}");
    assert!(said.contains("Saved bob's address: 2gzyxa5"), "{said}");
    assert!(said.contains("chatty direct on"), "{said}");
    // from before codes were signed
    for old in ["chatty1.AAAA", "chatty2.AAAA"] {
        let refused = run(&alice, &["add", "--yes", old], &format!("{ALICE_PW}\n"));
        assert!(!refused.status.success() && text(&refused).contains("starts with chatty3."), "{}", text(&refused));
    }

    // a different inbox for bob is not taken without asking
    let other = Invite::new("bob", &bob, inbox(2), client(1)).encode();
    let kept = run(&alice, &["add", "--yes", &other], &format!("{ALICE_PW}\n"));
    assert!(kept.status.success() && text(&kept).contains("Kept the address you had for bob"), "{}", text(&kept));
    // asked, only a yes takes it: anything else, or no answer, keeps the one you had
    for (answer, taken) in [("n\n", false), ("\n", false), ("y\n", true)] {
        let said = text(&run(&alice, &["add", &other], &format!("y\n{ALICE_PW}\n{answer}")));
        assert!(said.contains("bob has a new address"), "{said}");
        assert_eq!((said.contains("Kept the address"), said.contains("Saved bob's address")), (!taken, taken), "{said}");
    }
    // removing bob forgets it: added again, it is saved anew
    assert!(run(&alice, &["remove-contact", "bob"], &format!("{ALICE_PW}\n")).status.success());
    let again = run(&alice, &["add", "--yes", &other], &format!("{ALICE_PW}\n"));
    assert!(text(&again).contains("Saved bob's address"), "{}", text(&again));
}

#[test]
fn help_and_version() {
    let dir = tempfile::tempdir().unwrap();
    for word in ["help", "--help", "-h"] {
        let output = run(dir.path(), &[word], "");
        assert!(output.status.success(), "{word}");
        let said = text(&output);
        assert!(said.contains("setup") && said.contains("chat") && !said.contains("serve"), "{said}");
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
    copy_program(env!("CARGO_BIN_EXE_chatty"), &exe);
    let remove = |answer: &[u8]| {
        let mut child = Command::new(&exe)
            .arg("--home")
            .arg(dir.path())
            .args(["guard", "remove"])
            .env("CHATTY_NO_KEYRING", "1")
            .env("PATH", dir.path()) // no other sudo: the test must not ask you for your password
            .env_remove(LIBRARIES)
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
            .arg("contacts")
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
    assert!(text(&agreed).contains("No contacts yet"));
}

/// With a real `tor` (in CI, Chatty's own; elsewhere skipped where there is none it would run. There is
/// no Tor network here, so only the set-up and this computer's side are checked).
#[test]
fn a_real_tor_makes_the_same_address_each_time() {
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
    let alice = dir.path().join("alice");
    set_up(&alice, "alice", ALICE_PW);
    let start = |command: &str| {
        let mut started = chatty(&alice);
        started.args(command.split(' '));
        let mut started = Running::start(started);
        started.type_line(ALICE_PW);
        started
    };
    let mut on = start("direct on");
    let code = on.expect("chatty3.");
    assert!(on.finish().success());
    let invite = chatty::invite::Invite::decode(&code).unwrap();
    assert_eq!(chatty::tor::check_onion(&invite.inbox.host), Ok(()));
    // The chat starts Tor again, and goes on only if its keys give the same address.
    let mut chat = start("chat");
    chat.expect("chatting over Tor as alice");
    // It names what is missing: also its own Tor, if this is another.
    let line = chat.expect("Protection: NOT full");
    assert!(line.contains("CHATTY_NO_KEYRING"), "{line}");
    assert_eq!(line.contains("Chatty's own Tor"), !own, "{line}");
    chat.type_line("/invite");
    assert_eq!(chat.expect("chatty3."), code);
    // The same Tor without the address, and with it again.
    chat.type_line("/offline");
    chat.expect("you appear offline");
    chat.type_line("/online");
    chat.expect("you are online");
    chat.type_line("/quit");
    assert!(chat.finish().success());
    let mut hidden = start("chat --offline");
    hidden.expect("you appear offline");
    hidden.type_line("/quit");
    assert!(hidden.finish().success());
}

/// The program end to end: make addresses, exchange codes, chat.
#[cfg(unix)]
#[test]
fn two_friends_chat_over_tor() {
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
        codes.push(on.expect("chatty3."));
        assert!(on.finish().success());
        assert!(on.seen.iter().any(|l| l.contains("Nobody in between sees")), "{:?}", on.seen);
    }
    for (home, passphrase, code) in [(&alice, ALICE_PW, &codes[1]), (&bob, BOB_PW, &codes[0])] {
        let added = run(home, &["add", "--yes", code], &format!("{passphrase}\n"));
        assert!(added.status.success() && text(&added).contains("only once both have added the other"), "{}", text(&added));
        let onion = fake_tor::onion(if home == &alice { "bob" } else { "alice" });
        assert!(text(&added).contains(&onion), "{}", text(&added));
    }

    let mut a = Running::start(chatty_on_tor(&alice, "alice", &tor, &["chat"]));
    a.type_line(ALICE_PW);
    a.expect("chatting over Tor");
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
    // Tor was told of bob, and of a key that is nobody's; for making the address, only of that one.
    let authorized = |name: &str| {
        let network = tor.folder.lock().unwrap().clone().unwrap();
        std::fs::read_to_string(network.join(format!("{}.clients", fake_tor::onion(name)))).unwrap()
    };
    let bobs = format!("descriptor:x25519:{}", base32(&chatty::invite::Invite::decode(&codes[1]).unwrap().client));
    let now = authorized("alice");
    assert!(now.lines().count() == 2 && now.lines().any(|line| line == bobs), "{now}");
    let keys = |folder: &str| std::fs::read_dir(alice.join("inbox").join(folder)).unwrap().count();
    assert_eq!((keys("onion/authorized_clients"), keys("tor/friends")), (1, 0), "who the friends are is not left in files");
    b.type_line("/quit");
    assert!(b.finish().success());
    a.expect("bob went offline");
    // Removed in another terminal, bob is not authorized any more in the chat that runs here either.
    assert!(run(&alice, &["remove-contact", "bob"], &format!("{ALICE_PW}\n")).status.success());
    let removed = Instant::now();
    while authorized("alice").lines().count() != 1 || authorized("alice").contains(&bobs) {
        assert!(removed.elapsed() < WAIT, "bob can still find alice: {}", authorized("alice"));
        std::thread::sleep(Duration::from_millis(50));
    }
    a.type_line("/quit");
    assert!(a.finish().success());
    assert!(tor.asked.lock().unwrap().iter().all(|name| name.ends_with(".onion")));

    // Asked again, it is the same address.
    let mut on = Running::start(chatty_on_tor(&alice, "alice", &tor, &["direct", "on"]));
    on.type_line(ALICE_PW);
    assert_eq!(on.expect("chatty3."), codes[0]);
    assert!(on.finish().success());
    // Relays are gone, and the commands for them say so before they ask anything.
    let gone = run(&alice, &["serve"], "");
    assert!(!gone.status.success() && text(&gone).contains("no relays any more"), "{}", text(&gone));
}

/// alice and bob, who have each other's codes: their homes, and the folder where their Tor finds them.
#[cfg(target_os = "linux")]
fn two_friends(folder: &Path, tor: &fake_tor::FakeTor) -> [std::path::PathBuf; 3] {
    let network = folder.join("network");
    std::fs::create_dir(&network).unwrap();
    *tor.folder.lock().unwrap() = Some(network.clone());
    let (alice, bob) = (folder.join("alice"), folder.join("bob"));
    let mut codes = vec![];
    for (home, name, passphrase) in [(&alice, "alice", ALICE_PW), (&bob, "bob", BOB_PW)] {
        set_up(home, name, passphrase);
        let mut on = Running::start(chatty_on_tor(home, name, tor, &["direct", "on"]));
        on.type_line(passphrase);
        codes.push(on.expect("chatty3."));
        assert!(on.finish().success());
    }
    for (home, passphrase, code) in [(&alice, ALICE_PW, &codes[1]), (&bob, BOB_PW, &codes[0])] {
        assert!(run(home, &["add", "--yes", code], &format!("{passphrase}\n")).status.success());
    }
    [alice, bob, network]
}

/// The simple screen at a real terminal: a line is edited, stays below what arrives, and comes back with the up arrow.
#[cfg(target_os = "linux")]
#[test]
fn the_simple_screen_keeps_your_line_below_the_chat() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let tor = runtime.block_on(fake_tor::FakeTor::start());
    let [alice, bob, network] = two_friends(dir.path(), &tor);
    let mut b = Running::start(chatty_on_tor(&bob, "bob", &tor, &["chat"]));
    b.type_line(BOB_PW);
    b.expect("chatting over Tor");
    let mut a = Terminal::start_with(&alice, "chat --simple", "stty cols 60 rows 24; ", |command| {
        command
            .env("CHATTY_TOR", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/fake-tor.sh"))
            .env("CHATTY_TEST_ONION", fake_tor::onion("alice"))
            .env("CHATTY_TEST_TOR", &network)
            .env("CHATTY_TEST_SOCKS", tor.socks())
            .env("TERM", "xterm-256color");
    });
    a.expect("Passphrase: ");
    a.type_keys(&format!("{ALICE_PW}\r"));
    b.expect("alice is online");
    a.expect("bob is online");
    a.expect("bob> ");
    assert!(!a.text().contains("lamp"), "{}", a.text());
    // A letter at a time, as someone types; one is wrong, and put right.
    let type_in = |a: &mut Terminal, keys: &[&str]| {
        for key in keys {
            a.type_keys(key);
            std::thread::sleep(Duration::from_millis(30));
        }
    };
    type_in(&mut a, &["l", "a", "s", "\x1b[D", "b", "a", "\x1b[F", "ą"]);
    a.expect("labasą");
    a.seen.clear();
    b.type_line("pizza");
    a.expect("pizza");
    a.expect("> labasą"); // drawn again, below it
    type_in(&mut a, &["\x7f", "\r"]);
    b.expect("alice: labas");
    // Two lines at once are two. Something pasted is one, and waits for its Enter.
    a.type_keys("pirmas\rantras\r");
    b.expect("alice: pirmas");
    b.expect("alice: antras");
    a.type_keys("\x1b[200~trys\nketuri\x1b[201~");
    a.expect("trys keturi");
    type_in(&mut a, &["\r"]);
    b.expect("alice: trys keturi");
    type_in(&mut a, &["\x1b[A", "\x1b[A", "\x1b[A", "\x1b[A", "\r"]);
    b.expect("alice: labas");
    type_in(&mut a, &["/", "q", "u", "i", "t", "\r"]);
    let shown = a.finish();
    assert!(!shown.contains("panicked"), "{shown}");
}

/// The window at a real terminal: covered while you are elsewhere, locked, opened again.
#[cfg(target_os = "linux")]
#[test]
fn the_window_covers_and_locks_the_chats() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let tor = runtime.block_on(fake_tor::FakeTor::start());
    let [alice, bob, network] = two_friends(dir.path(), &tor);

    let mut b = Running::start(chatty_on_tor(&bob, "bob", &tor, &["chat"]));
    b.type_line(BOB_PW);
    b.expect("chatting over Tor");
    let tool = format!("ctwin{}", std::process::id() % 100_000);
    let mut a = Terminal::start_with(&alice, "chat", "stty cols 90 rows 24; ", |command| {
        command
            .env("CHATTY_TOR", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/fake-tor.sh"))
            .env("CHATTY_TEST_ONION", fake_tor::onion("alice"))
            .env("CHATTY_TEST_TOR", &network)
            .env("CHATTY_TEST_SOCKS", tor.socks())
            .env("CHATTY_STILL", "1")
            .env("CHATTY_EXTRA_KNOWN_TOOLS", &tool) // listed only for this Chatty
            .env_remove("CHATTY_ALLOW_DEBUGGING")
            .env("TERM", "xterm-256color")
            .env_remove("CHATTY_COVER");
    });
    a.expect("Welcome back");
    a.seen.clear();
    a.type_keys(ALICE_PW);
    std::thread::sleep(Duration::from_millis(300)); // or Enter would be part of a paste
    a.type_keys("\r");
    b.expect("alice is online");
    b.type_line("pizza");
    a.expect("pizza");
    a.seen.clear();
    a.type_keys("\x1b[O"); // the terminal: another window is in front
    a.expect("covered");
    a.seen.clear(); // the last of what was drawn before
    b.type_line("ravioli");
    a.expect("message");
    assert!(!a.text().contains("ravioli") && !a.text().contains("pizza"), "{}", a.text());
    a.type_keys("\x1b[I");
    a.expect("ravioli");
    a.type_keys("x");
    a.expect("x");
    a.type_keys("\x0c"); // Ctrl-L
    a.expect("locked");
    a.seen.clear(); // the last of what was drawn before
    b.type_line("lasagne");
    a.expect("message");
    a.type_keys("not it");
    std::thread::sleep(Duration::from_millis(300));
    a.type_keys("\r");
    a.expect("Caps");
    a.type_keys(ALICE_PW);
    std::thread::sleep(Duration::from_millis(300));
    a.type_keys("\r");
    a.expect("lasagne");
    assert!(!a.text().contains("pizza") && !a.text().contains("ravioli"), "what was read is gone: {}", a.text());
    // A spy tool that leaves Chatty alone: the window locks, and stays locked while it runs.
    let program = dir.path().join(&tool);
    a.seen.clear();
    let mut running = idle_as(&program);
    a.expect("locked");
    let unlock = |a: &mut Terminal| {
        a.type_keys(ALICE_PW);
        std::thread::sleep(Duration::from_millis(300));
        a.type_keys("\r");
    };
    unlock(&mut a);
    a.expect("until");
    running.kill().unwrap();
    running.wait().unwrap();
    unlock(&mut a);
    b.type_line("gnocchi");
    a.expect("gnocchi");
    a.type_keys("\x11"); // Ctrl-Q
    assert!(a.finish().contains("\x1b[?1004l"), "the terminal is told to stop reporting");
    b.type_line("/quit");
    assert!(b.finish().success());
}

/// A contact changes in a running chat only with your passphrase, which it asks for on a page of its own.
#[cfg(target_os = "linux")]
#[test]
fn a_running_chat_asks_for_your_passphrase_to_change_a_contact() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let tor = runtime.block_on(fake_tor::FakeTor::start());
    let [alice, bob, network] = two_friends(dir.path(), &tor);
    let mut b = Running::start(chatty_on_tor(&bob, "bob", &tor, &["chat"]));
    b.type_line(BOB_PW);
    b.expect("chatting over Tor");
    let mut a = Terminal::start_with(&alice, "chat", "stty cols 90 rows 24; ", |command| {
        command
            .env("CHATTY_TOR", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/fake-tor.sh"))
            .env("CHATTY_TEST_ONION", fake_tor::onion("alice"))
            .env("CHATTY_TEST_TOR", &network)
            .env("CHATTY_TEST_SOCKS", tor.socks())
            .env("CHATTY_STILL", "1")
            .env("TERM", "xterm-256color");
    });
    let enter = |a: &mut Terminal, text: &str| {
        a.type_keys(text);
        std::thread::sleep(Duration::from_millis(300)); // or Enter would be part of a paste
        a.type_keys("\r");
    };
    let contacts = || text(&run(&alice, &["contacts"], &format!("{ALICE_PW}\n")));
    a.expect("Welcome back");
    enter(&mut a, ALICE_PW);
    b.expect("alice is online");
    b.type_line("pizza");
    a.expect("pizza");
    let ask = |a: &mut Terminal| {
        a.seen.clear();
        enter(a, "/remove bob");
        a.expect("yes/no");
        std::thread::sleep(Duration::from_secs(1)); // (what comes at once is no answer)
        a.type_keys("\x1b[B"); // from No to Yes
        a.type_keys("\r");
        a.expect("is needed"); // (the page)
    };
    ask(&mut a);
    a.type_keys("\x1b");
    a.expect("kept");
    a.expect("pizza"); // (what was read is still there)
    assert!(contacts().contains("bob"));
    ask(&mut a);
    enter(&mut a, "not it");
    a.expect("Caps");
    enter(&mut a, ALICE_PW);
    a.expect("removed");
    assert!(!a.text().contains(ALICE_PW));
    assert!(!contacts().contains("bob"));
    a.type_keys("\x11"); // Ctrl-Q
    a.finish();
    b.type_line("/quit");
    b.finish();
}

/// `run`, on a computer whose user's own folders are all in `user`.
fn run_as(user: &Path, home: &Path, args: &[&str], input: &str) -> Output {
    let mut command = chatty(home);
    for name in ["HOME", "XDG_DATA_HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA"] {
        command.env(name, user);
    }
    let mut child = command.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes()); // (it may have ended already)
    child.wait_with_output().unwrap()
}

#[test]
fn a_wipe_asks_first_and_erases_only_chattys_files() {
    let dir = tempfile::tempdir().unwrap();
    let (user, home) = (dir.path().join("user"), dir.path().join("alice"));
    let photo = user.join("Downloads/chatty/bob/photo.jpg");
    std::fs::create_dir_all(photo.parent().unwrap()).unwrap();
    std::fs::write(&photo, "a photo").unwrap();
    set_up(&home, "alice", ALICE_PW);
    std::fs::write(home.join("notes.txt"), "mine").unwrap();
    // Nobody is there to ask.
    let refused = run_as(&user, &home, &["wipe"], "erase\n");
    assert!(!refused.status.success() && text(&refused).contains("--yes"), "{}", text(&refused));
    assert!(home.join("identity.key").exists() && home.join("store.json").exists());

    let wiped = run_as(&user, &home, &["wipe", "--yes"], "");
    assert!(wiped.status.success(), "{}", text(&wiped));
    let left: Vec<_> = std::fs::read_dir(&home).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(left, ["notes.txt"]);
    assert!(text(&wiped).contains("notes.txt") && text(&wiped).contains("files you received"), "{}", text(&wiped));
    assert!(photo.exists());
    assert!(text(&run_as(&user, &home, &["wipe"], "")).contains("nothing of Chatty's"));

    let wiped = run_as(&user, &home, &["wipe", "--yes", "--received"], "");
    assert!(wiped.status.success() && !user.join("Downloads/chatty").exists(), "{}", text(&wiped));
}

#[test]
fn a_wipe_that_was_cut_short_is_finished_before_anything_else() {
    let dir = tempfile::tempdir().unwrap();
    let (user, home) = (dir.path().join("user"), dir.path().join("alice"));
    std::fs::create_dir(&user).unwrap();
    set_up(&home, "alice", ALICE_PW);
    // Not Chatty's: nothing is erased, and nothing else is done either.
    std::fs::write(home.join("wipe.pending"), "yes please").unwrap();
    let refused = run_as(&user, &home, &["contacts"], &format!("{ALICE_PW}\n"));
    assert!(!refused.status.success() && text(&refused).contains("Nothing was erased"), "{}", text(&refused));
    assert!(home.join("identity.key").exists());
    let marker = r#"{"format": "chatty-wipe-v1", "all": false, "received": [], "program": false}"#;
    std::fs::write(home.join("wipe.pending"), marker).unwrap();
    let finished = run_as(&user, &home, &["contacts"], &format!("{ALICE_PW}\n"));
    assert!(finished.status.success() && text(&finished).contains("Finishing it now"), "{}", text(&finished));
    assert!(!home.exists());
    assert!(text(&run_as(&user, &home, &["contacts"], "")).contains("chatty setup"));
}

/// What an unfinished erase was to take, by its marker, from outside the folder with that marker: an installed
/// program, received files and another profile. (Homes without a key of use: nothing here opens one.)
struct Unfinished {
    dir: tempfile::TempDir,
}

impl Unfinished {
    const WORK: &str = ".chatty-profiles/work/identity.key";

    fn new(marker_in: &str) -> Unfinished {
        let here = Unfinished { dir: tempfile::tempdir().unwrap() };
        for file in [here.home().join("identity.key"), here.user().join(Self::WORK), here.program(), here.photo()] {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x").unwrap();
        }
        let marker = r#"{"format": "chatty-wipe-v1", "all": true, "received": ["bob", "nobody"], "program": true}"#;
        std::fs::create_dir_all(here.home().join(marker_in)).unwrap();
        std::fs::write(here.home().join(marker_in).join("wipe.pending"), marker).unwrap();
        here
    }

    fn user(&self) -> std::path::PathBuf {
        self.dir.path().join("user")
    }

    fn home(&self) -> std::path::PathBuf {
        self.user().join(".chatty")
    }

    fn photo(&self) -> std::path::PathBuf {
        self.user().join("Downloads/chatty/bob/photo.jpg")
    }

    fn program(&self) -> std::path::PathBuf {
        self.user().join(if cfg!(windows) { "chatty/bin/chatty.exe" } else { ".local/bin/chatty" })
    }

    fn all_beyond_is_there(&self) -> bool {
        self.photo().exists() && self.program().exists() && self.user().join(Self::WORK).exists()
    }
}

#[test]
fn an_unfinished_wipe_takes_nothing_from_elsewhere_if_nobody_agrees() {
    // In the folder itself, and in one of a profile beside it that nobody has open.
    for marker_in in ["", "../.chatty-profiles/x", "profiles/x"] {
        let here = Unfinished::new(marker_in);
        #[cfg(unix)]
        let _open = {
            // The same while a chat is open there, and in a folder that can't be changed (which root can all the same).
            use std::os::unix::fs::PermissionsExt;
            let closed = here.home().join(marker_in);
            if !marker_in.is_empty() {
                std::fs::set_permissions(closed, std::fs::Permissions::from_mode(0o500)).unwrap();
                chatty::wipe::InUse::share(&here.home()).unwrap()
            } else {
                None
            }
        };
        for _ in 0..2 {
            let said = run_as(&here.user(), &here.home(), &["contacts"], "erase\nyes\n");
            assert!(here.all_beyond_is_there(), "{marker_in}: {}", text(&said));
            assert_eq!(here.home().join("identity.key").exists(), !marker_in.is_empty(), "only what is beside the marker");
        }
    }
    let here = Unfinished::new("");
    let said = run_as(&here.user(), &here.home(), &["contacts"], "");
    assert!(!said.status.success() && text(&said).contains("chatty wipe --all --received --program"), "{}", text(&said));
    // As it says.
    let wiped = run_as(&here.user(), &here.home(), &["wipe", "--yes", "--all", "--received", "--program"], "");
    assert!(!here.photo().exists() && !here.home().exists() && !here.user().join(".chatty-profiles").exists(), "{}", text(&wiped));
}

#[cfg(target_os = "linux")]
#[test]
fn an_unfinished_wipe_takes_the_rest_once_you_agree() {
    for (answer, more, goes) in [("erase", false, true), ("no", false, false), ("erase", true, false)] {
        let here = Unfinished::new("");
        // Whatever a folder is called.
        std::fs::create_dir(here.user().join(".chatty-profiles/a\x1b[2J\nb")).unwrap();
        let mut terminal = Terminal::start_with(&here.home(), "contacts", "", |command| {
            command.env("HOME", here.user()).env("CHATTY_NO_KEYRING", "1");
        });
        terminal.expect("Type erase");
        assert!(here.all_beyond_is_there() && here.home().join("identity.key").exists(), "it asks first");
        let asked = terminal.text();
        for shown in ["- work", "chatty/bob (1)", "bin/chatty", "a\u{fffd}[2J\u{fffd}b"] {
            assert!(asked.contains(shown), "{shown} in {asked:?}");
        }
        assert!(!asked.contains("nobody") && !asked.contains("[2J\r\nb"), "{asked:?}");
        if more {
            std::fs::create_dir(here.user().join(".chatty-profiles/another")).unwrap();
            // you agree to what you were shown
        }
        terminal.type_keys(&format!("{answer}\r"));
        let said = terminal.finish();
        assert_eq!(here.home().join("identity.key").exists(), more, "{said}");
        if goes {
            assert!(!here.photo().exists() && !here.program().exists() && !here.home().exists(), "{said}");
        } else {
            assert!(here.all_beyond_is_there(), "{said}");
        }
    }
}

/// The two ways in which an open chat erases itself, at a real terminal: the panic key, and a
/// countdown once a debugger is attached, which Ctrl-C stops.
#[cfg(target_os = "linux")]
#[test]
#[allow(unsafe_code)]
fn an_open_chat_erases_itself_by_the_panic_key_or_after_a_countdown() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let tor = runtime.block_on(fake_tor::FakeTor::start());
    let network = dir.path().join("network");
    std::fs::create_dir(&network).unwrap();
    *tor.folder.lock().unwrap() = Some(network.clone());
    let home = dir.path().join("alice");
    set_up(&home, "alice", ALICE_PW);
    let mut on = Running::start(chatty_on_tor(&home, "alice", &tor, &["direct", "on"]));
    on.type_line(ALICE_PW);
    assert!(on.finish().success());
    let chosen = run(&home, &["guard", "erase", "on"], &format!("{ALICE_PW}\n"));
    assert!(chosen.status.success() && text(&chosen).contains("no way back"), "{}", text(&chosen));
    std::fs::write(home.join("notes.txt"), "mine").unwrap();

    let key = std::fs::read(home.join("identity.key")).unwrap();
    let open = |attacked: bool| {
        let mut chat = Terminal::start_with(&home, "chat", "stty cols 90 rows 24; echo pid=$$; exec ", |command| {
            command
                .env("CHATTY_TOR", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/fake-tor.sh"))
                .env("CHATTY_TEST_ONION", fake_tor::onion("alice"))
                .env("CHATTY_TEST_TOR", &network)
                .env("CHATTY_TEST_SOCKS", tor.socks())
                .env("CHATTY_STILL", "1")
                .env("HOME", dir.path())
                .env_remove("CHATTY_ALLOW_DEBUGGING")
                .env("TERM", "xterm-256color");
        });
        if attacked {
            // What was found the last time comes before the page that asks for the passphrase.
            chat.expect("Press Enter to go on");
            let said = chat.text();
            assert!(said.contains("Chatty stopped itself on") && !said.contains("Welcome back"), "{said}");
            assert!(said.contains("debugger is attached") || said.contains("the network part was changed"), "{said}");
            chat.type_keys("\r");
        }
        chat.expect("Welcome back");
        let shown = chat.text();
        let starter = shown.split("pid=").nth(1).unwrap().lines().next().unwrap().trim();
        let pid: libc::pid_t = chatty_of(starter);
        chat.seen.clear();
        chat.type_keys(ALICE_PW);
        std::thread::sleep(Duration::from_millis(300)); // or Enter would be part of a paste
        chat.type_keys("\r");
        chat.expect("friends"); // (what is drawn comes in pieces: one word at a time)
        (chat, pid)
    };

    let (mut chat, pid) = open(false);
    // Nobody pulls the files from under an open chat.
    let refused = run(&home, &["wipe", "--yes"], "");
    assert!(!refused.status.success() && text(&refused).contains("Chatty is open in"), "{}", text(&refused));
    assert!(home.join("identity.key").exists() && !home.join("wipe.pending").exists());
    // SAFETY: attaches to the program this test started, without halting it; no memory is involved.
    let attached = unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0usize, 0usize) } == 0;
    if attached {
        chat.expect("press Ctrl-C");
        chat.expect("58 seconds");
        assert!(home.join("identity.key").exists());
        chat.type_keys("\x03");
        // SAFETY: a debugger has to see its program's threads end, before that can go on.
        unsafe { while libc::waitpid(pid, std::ptr::null_mut(), libc::__WALL) == -1 && *libc::__errno_location() == libc::EINTR {} }
        let shown = chat.finish();
        assert!(!shown.contains("Erasing.") && home.join("identity.key").exists() && home.join("store.json").exists(), "{shown}");
        // Strangers speak to the network part: that it says so must not cost you your key.
        assert!(std::fs::read(home.join("identity.key")).unwrap() == key, "the key file was changed");
        let (mut watched, pid) = open(true);
        assert!(!home.join("attack-note").exists(), "it was said, and the keys were opened since");
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let starter = stat.rsplit_once(')').unwrap().1.split_ascii_whitespace().nth(1).unwrap();
        let children = std::fs::read_to_string(format!("/proc/{starter}/task/{starter}/children")).unwrap();
        let network: libc::pid_t = children.split_ascii_whitespace().nth(1).unwrap().parse().unwrap();
        // SAFETY: as above.
        assert_eq!(unsafe { libc::ptrace(libc::PTRACE_SEIZE, network, 0usize, 0usize) }, 0);
        // SAFETY: as above.
        unsafe { while libc::waitpid(network, std::ptr::null_mut(), libc::__WALL) == -1 && *libc::__errno_location() == libc::EINTR {} }
        watched.expect("watched by another program");
        let shown = watched.finish();
        assert!(!shown.contains("press Ctrl-C") && home.join("identity.key").exists(), "{shown}");
        (chat, _) = open(true);
    } else {
        eprintln!("skipped: no ptrace on a closed process here");
    }

    chat.type_keys("\x18"); // Ctrl-X
    chat.expect("Erase");
    for letter in ["e", "r", "a", "s"] {
        chat.type_keys(letter);
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(home.join("identity.key").exists(), "not before the whole word");
    chat.type_keys("e");
    let shown = chat.finish();
    assert!(shown.contains("are erased"), "{shown}");
    let left: Vec<_> = std::fs::read_dir(&home).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(left, ["notes.txt"]);
}

/// Chatty itself: the first child of the process that was started. (In a chat, the second speaks to the network.)
#[cfg(target_os = "linux")]
fn chatty_of(starter: &str) -> libc::pid_t {
    let children = std::fs::read_to_string(format!("/proc/{starter}/task/{starter}/children")).unwrap();
    children.split_ascii_whitespace().next().unwrap().parse().unwrap()
}

/// Send one of the two processes a signal, and see how the one that was started ends.
#[cfg(target_os = "linux")]
#[test]
#[allow(unsafe_code)]
fn the_two_processes_of_chatty_end_and_stop_together() {
    use std::os::unix::process::ExitStatusExt;
    let dir = tempfile::tempdir().unwrap();
    let until = |what: &str, done: &mut dyn FnMut() -> bool| {
        let asked = Instant::now();
        while !done() {
            assert!(asked.elapsed() < WAIT, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let state = |pid: libc::pid_t| -> Option<char> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit_once(')')?.1.trim_start().chars().next()
    };
    // SAFETY: only sends a signal to a process that this test started, and that has not been waited for.
    let send = |pid: libc::pid_t, signal| assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
    let start = || {
        let mut command = chatty(dir.path());
        command.arg("setup");
        // Whoever runs the tests may have had Ctrl-C ignored, as a shell does in the background, and Chatty keeps to that.
        // SAFETY: between fork and exec, this only calls `signal`, which is safe there.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut command, || {
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                Ok(())
            });
        }
        let mut asks = Running::start(command);
        asks.expect("Your username");
        let starter = libc::pid_t::try_from(asks.child.id()).unwrap();
        (asks, starter, chatty_of(&starter.to_string()))
    };
    for to_starter in [true, false] {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGKILL] {
            let (mut asks, starter, chatty) = start();
            send(if to_starter { starter } else { chatty }, signal);
            assert_eq!(asks.child.wait().unwrap().signal(), Some(signal), "to its starter: {to_starter}");
            until("Chatty goes on without its starter", &mut || matches!(state(chatty), None | Some('Z')));
        }
    }
    // Only `wipe` itself has a use for one process: no word in another command makes it so.
    let home = dir.path().join("alice");
    set_up(&home, "alice", ALICE_PW);
    let mut command = chatty(&home);
    command.args(["remove-contact", "--", "--wait-for"]);
    let named = Running::start(command);
    until("it is one process", &mut || {
        let starter = named.child.id();
        std::fs::read_to_string(format!("/proc/{starter}/task/{starter}/children")).unwrap().trim().parse::<u32>().is_ok()
    });

    let (mut asks, starter, chatty) = start();
    send(chatty, libc::SIGSTOP);
    until("its starter goes on", &mut || state(starter) == Some('T'));
    send(starter, libc::SIGCONT);
    until("Chatty does not go on", &mut || state(chatty) == Some('S') && state(starter) == Some('S'));
    assert!(!asks.finish().success(), "nobody answered it");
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
    let mut on = Running::start(chatty_on_tor(&home, "alice", &tor, &["direct", "on"]));
    on.type_line(ALICE_PW);
    assert!(on.finish().success());
    // Even if it may erase the key after a debugger: a spy tool by name is none.
    assert!(run(&home, &["guard", "erase", "on"], &format!("{ALICE_PW}\n")).status.success());
    // Listed only for this Chatty, so no other one running now reacts to it.
    let name = format!("cttor{}", std::process::id() % 100_000);
    let mut command = chatty_on_tor(&home, "alice", &tor, &["chat"]);
    command.env("CHATTY_EXTRA_KNOWN_TOOLS", &name).env_remove("CHATTY_ALLOW_DEBUGGING");
    let mut chat = Running::start(command);
    chat.type_line(ALICE_PW);
    chat.expect("chatting over Tor");

    let parent = |pid: &str| {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let after_name = stat.rsplit_once(')')?.1; // state, parent, ...
        let mut fields = after_name.split_whitespace();
        (fields.next()? != "Z").then(|| fields.next().map(str::to_owned))?
    };
    let starter = chat.child.id().to_string();
    let its_children = || -> Vec<String> {
        let processes = std::fs::read_dir("/proc").unwrap().flatten().map(|entry| entry.file_name().to_string_lossy().into_owned());
        // Of its starter's children, those that are no part of Chatty are Tor.
        let is_chatty = |pid: &String| std::fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|name| name.trim() == "chatty");
        processes.filter(|pid| parent(pid).as_ref() == Some(&starter) && !is_chatty(pid)).collect()
    };
    let asked = Instant::now();
    let mut children = its_children();
    while children.is_empty() {
        assert!(asked.elapsed() < WAIT, "its Tor never ran");
        std::thread::sleep(Duration::from_millis(20));
        children = its_children();
    }

    let mut tool = idle_as(&dir.path().join(&name));
    // (Its input stays open: the end of it would end the chat.)
    let asked = Instant::now();
    let status = loop {
        match chat.child.try_wait().unwrap() {
            Some(status) => break status,
            None => assert!(asked.elapsed() < WAIT, "it goes on"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let _ = tool.kill();
    let _ = tool.wait();
    assert_eq!(status.code(), Some(70), "{}", chat.seen.join("\n"));
    assert!(home.join("identity.key").exists() && !home.join("wipe.pending").exists());
    // Without Chatty's help it would go on for up to 15 seconds.
    let asked = Instant::now();
    while children.iter().any(|pid| parent(pid).is_some()) {
        assert!(asked.elapsed() < Duration::from_secs(3), "Tor goes on without Chatty");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[test]
fn without_tor_installed_there_is_no_address() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("alice");
    set_up(&home, "alice", ALICE_PW);
    let mut command = chatty(&home);
    command.args(["direct", "on"]).env("CHATTY_TOR", dir.path().join("no-such-tor"));
    let mut on = Running::start(command);
    on.type_line(ALICE_PW);
    on.expect("Tor is not installed");
    assert!(!on.finish().success());
    assert!(text(&run(&home, &["direct"], &format!("{ALICE_PW}\n"))).contains("no address yet"));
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
    for command in [&[][..], &["setup"], &["contacts"], &["reanchor"], &["direct", "on"]] {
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

#[test]
fn setup_gives_no_real_name_and_takes_no_weak_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("alice");
    let setup = |input: &str| {
        let mut command = chatty(&home);
        command
            .arg("setup")
            .env("USER", "jonas")
            .env("USERNAME", "jonas")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    };
    let refused = setup("\npassword\npassword\n");
    assert!(!refused.status.success() && text(&refused).contains("too easy to guess"), "{}", text(&refused));
    assert!(!home.join("identity.key").exists());
    let made = setup(&format!("?\n\n{ALICE_PW}\n{ALICE_PW}\n"));
    assert!(made.status.success() && !text(&made).contains("jonas"), "{}", text(&made));
}

#[cfg(target_os = "linux")]
#[test]
fn setup_asks_again_and_can_make_a_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let mut terminal = Terminal::set_up(&dir.path().join("alice"));
    terminal.expect("for another): ");
    terminal.type_keys("\r");
    terminal.expect("Passphrase: ");
    terminal.seen.clear(); // the next question is the one to wait for
    terminal.type_keys("hunter2hunter2\r");
    terminal.expect("too easy to guess");
    terminal.expect("Passphrase: ");
    terminal.type_keys("\r"); // make one
    terminal.expect("Write it down on paper.");
    let shown = terminal.text();
    let made = shown.split("Your random passphrase:").nth(1).unwrap().split_whitespace().take(5).collect::<Vec<_>>().join(" ");
    terminal.seen.clear();
    terminal.type_keys("\r");
    terminal.expect("\x1b[?1049l"); // back from the screen it was shown on
    terminal.expect("Passphrase: ");
    terminal.type_keys(&format!("{made}\r"));
    terminal.expect("Repeat passphrase: ");
    terminal.type_keys(&format!("{made}\r"));
    terminal.expect("Created your identity");
}

#[test]
fn a_changed_passphrase_is_the_only_one_that_opens() {
    let dir = tempfile::tempdir().unwrap();
    set_up(dir.path(), "alice", ALICE_PW);
    let new = "another long passphrase";
    let wrong = run(dir.path(), &["passphrase"], &format!("wrong\n{new}\n{new}\n"));
    assert!(!wrong.status.success());
    let changed = run(dir.path(), &["passphrase"], &format!("{ALICE_PW}\n{new}\n{new}\n"));
    assert!(changed.status.success() && text(&changed).contains("Your passphrase is changed"), "{}", text(&changed));
    assert!(!run(dir.path(), &["contacts"], &format!("{ALICE_PW}\n")).status.success());
    assert!(run(dir.path(), &["contacts"], &format!("{new}\n")).status.success());
}

#[test]
fn a_key_that_is_not_tied_needs_no_recovery() {
    let dir = tempfile::tempdir().unwrap();
    assert!(text(&run(dir.path(), &["recover"], "")).contains("chatty setup"));
    set_up(dir.path(), "alice", ALICE_PW);
    let recover = run(dir.path(), &["recover"], "");
    assert!(recover.status.success() && text(&recover).contains("nothing to recover"), "{}", text(&recover));
    let code = run(dir.path(), &["recovery-code"], &format!("{ALICE_PW}\n"));
    assert!(!code.status.success() && text(&code).contains("needs a terminal"), "{}", text(&code));
}

/// How often this computer was asked to send something and had no way to (Linux counts it):
/// with no network but the loopback one, that is every connection and look-up that would leave it.
#[cfg(target_os = "linux")]
fn tried_to_leave() -> u64 {
    let read = |file: &str| std::fs::read_to_string(file).unwrap_or_default(); // (there may be no IPv6)
    let table = read("/proc/net/snmp");
    let mut ip = table.lines().filter_map(|line| line.strip_prefix("Ip:")).map(str::split_whitespace);
    let (names, counts) = (ip.next().unwrap(), ip.next().unwrap());
    let v4 = names.zip(counts).find(|(name, _)| *name == "OutNoRoutes").unwrap().1.parse::<u64>().unwrap();
    let v6 = read("/proc/net/snmp6").lines().find_map(|line| line.strip_prefix("Ip6OutNoRoutes")?.trim().parse().ok());
    v4 + v6.unwrap_or(0)
}

/// Turn on the loopback network, which is off in a new network namespace.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn turn_on_loopback() {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    // SAFETY: an ifreq is plain numbers, for which zeros are valid; the call reads it, and it outlives it.
    let done = unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        (request.ifr_name[0], request.ifr_name[1]) = (b'l' as libc::c_char, b'o' as libc::c_char);
        request.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        libc::ioctl(std::os::fd::AsRawFd::as_raw_fd(&socket), libc::SIOCSIFFLAGS as _, &request)
    };
    assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
}

/// Set up, make an address, add a friend, chat, and leave: nothing of it may try to send
/// anything past this computer, not even to look up a name. (Tor itself does, of course: a
/// stand-in takes its place here.) Nor may a chat whose own Tor is an old one, which it
/// would have to replace.
///
/// This test runs itself again where there is no network but the loopback one.
#[cfg(target_os = "linux")]
#[test]
fn a_chat_sends_nothing_past_this_computer_but_through_tor() {
    const INSIDE: &str = "CHATTY_TEST_WITHOUT_NETWORK";
    let dir = tempfile::tempdir().unwrap();
    if std::env::var_os(INSIDE).is_none() {
        // As root: everyone else needs a user namespace for it, and Chatty warns of those.
        let root = chatty::hardening::euid() == 0;
        let without_network = || {
            let mut command = Command::new(if root { "env" } else { "sudo" });
            command.args(if root { &[][..] } else { &["-n", "env"] }).arg(format!("{INSIDE}=1"));
            command.args(["unshare", "--net", "--mount"]);
            command
        };
        if !without_network().arg("true").output().is_ok_and(|output| output.status.success()) {
            assert!(std::env::var_os("CI").is_none(), "CI has to run this test: as root, or with a sudo that asks for no password");
            eprintln!("skipped: it takes root to make a network of one's own (unshare)");
            return;
        }
        // Names are looked up at a server that is not on this computer, whatever is set up here.
        let (server, order) = (dir.path().join("resolv.conf"), dir.path().join("nsswitch.conf"));
        std::fs::write(&server, "nameserver 192.0.2.53\n").unwrap();
        std::fs::write(&order, "hosts: files dns\n").unwrap();
        let script = r#"mount --bind "$1" /etc/resolv.conf && mount --bind "$2" /etc/nsswitch.conf && shift 2 && exec "$@""#;
        let mut inside = without_network();
        inside.args(["sh", "-c", script, "sh"]).args([&server, &order]).arg(std::env::current_exe().unwrap());
        inside.args(["--exact", "--nocapture", "a_chat_sends_nothing_past_this_computer_but_through_tor"]);
        let output = inside.output().unwrap();
        assert!(output.status.success() && text(&output).contains("nothing left this computer"), "{}", text(&output));
        return;
    }

    turn_on_loopback();
    // First, that it would be noticed.
    let mut before = tried_to_leave();
    let mut noticed = |what: &str| {
        let now = tried_to_leave();
        assert!(now > before, "{what} is not noticed");
        before = now;
    };
    assert!(std::net::TcpStream::connect("192.0.2.1:443").is_err());
    noticed("a connection");
    assert!(std::net::ToSocketAddrs::to_socket_addrs("chatty-test.invalid:443").is_err());
    noticed("a look-up");
    let before = tried_to_leave();

    two_friends_chat_over_tor();
    assert_eq!(tried_to_leave(), before, "a chat went past Tor");

    // With an old Tor of its own, and no other to get the new one through.
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let tor = runtime.block_on(fake_tor::FakeTor::start());
    let network = dir.path().join("network");
    std::fs::create_dir(&network).unwrap();
    *tor.folder.lock().unwrap() = Some(network);
    let (home, data, nowhere) = (dir.path().join("alice"), dir.path().join("data"), dir.path().join("nowhere"));
    set_up(&home, "alice", ALICE_PW);
    let mut on = Running::start(chatty_on_tor(&home, "alice", &tor, &["direct", "on"]));
    on.type_line(ALICE_PW);
    assert!(on.finish().success());
    let old = data.join("chatty/tor/1.0/tor");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(old.join("tor"), "").unwrap();
    let mut command = chatty(&home);
    command.arg("chat").env_remove("CHATTY_TOR").env("XDG_DATA_HOME", &data).env("PATH", &nowhere);
    let mut chat = Running::start(command);
    chat.type_line(ALICE_PW);
    chat.expect("Chatty's own Tor is an old version");
    chat.expect("chatty direct on");
    assert!(!chat.finish().success());
    assert_eq!(tried_to_leave(), before, "Chatty went for a new Tor without asking");
    println!("nothing left this computer");
}

/// Your bridges go from the file into the signed store, and a command changes them.
#[cfg(unix)]
#[test]
fn bridges_are_kept_in_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("alice");
    set_up(&home, "alice", ALICE_PW);
    let bridges = |args: &[&str]| {
        let mut command = chatty(&home);
        let command = command.arg("bridges").args(args).env("CHATTY_HOME", &home).env_remove("CHATTY_BRIDGES");
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(format!("{ALICE_PW}\n").as_bytes()).unwrap();
        text(&child.wait_with_output().unwrap())
    };
    let none = bridges(&[]);
    assert!(none.contains("You have no bridges"), "{none}");
    let line = "192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567";
    std::fs::write(home.join("bridges.txt"), format!("# mine\r\nBridge {line}\r\n")).unwrap();
    let taken = bridges(&[]);
    assert!(taken.contains("signed store now") && taken.contains(line), "{taken}");
    std::fs::remove_file(home.join("bridges.txt")).unwrap();
    assert!(bridges(&[]).contains(line), "they stay without the file");
    let other = dir.path().join("list");
    std::fs::write(&other, "snowflake\n").unwrap();
    let set = bridges(&["set", other.to_str().unwrap()]);
    assert!(set.contains("only through these bridges (1)"), "{set}");
    std::fs::write(&other, "nonsense").unwrap();
    assert!(bridges(&["set", other.to_str().unwrap()]).contains("cannot use your bridges"));
    let kept = bridges(&[]);
    assert!(kept.contains("snowflake") && !kept.contains(line), "{kept}");
    bridges(&["off"]);
    assert!(bridges(&[]).contains("You have no bridges"));
}
