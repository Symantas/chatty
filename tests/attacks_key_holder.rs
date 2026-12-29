// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What someone gets who has taken over the part with your keys, within its limits, by asking the launcher or by
//! what it may open itself (Linux and Windows). `common/attack.rs` says how attacks that still work are marked.
//!
//! What the launcher does depends on whether Chatty has a window of its own or runs in a terminal, so it is asked in both:
//! what it does in a terminal shows that the attack is one, where the window refuses it.
//!
//! A chat begins once in a process, so each attack has one of its own: this test program again. On Linux the launcher is
//! another one still. On Windows it is in the same, with links as between two: what it answers is tested there, and not
//! what Windows keeps the two from.
#![cfg(any(target_os = "linux", windows))]

#[path = "common/attack.rs"]
mod attack;

#[cfg(target_os = "linux")]
use std::io::Read;
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(target_os = "linux")]
use std::process::{Child, Stdio};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use attack::{closed, open_until, Outcome};
use chatty::parts::channel::{pair, Channel};
use chatty::parts::launcher::{Dialogs, Lanes, Launcher, OfWindow, Pids, Serving};
use chatty::parts::wire::{Begin, ClipboardAsks, ClipboardSays, StartSays};
use chatty::profiles;
use chatty::sandbox::{enter, Allowed, Part};

const FOLDER: &str = "CHATTY_TEST_TAKEN_OVER";
/// Set: Chatty has a window of its own.
const WINDOW: &str = "CHATTY_TEST_WITH_WINDOW";
/// Before the outcome, in what the process of an attack says.
const GOT_IN: &str = "outcome: got in: ";
const REFUSED: &str = "outcome: refused: ";
const CANNOT_RUN: &str = "outcome: cannot run: ";

/// Your files: Chatty's home is `home` in here.
struct Yours(tempfile::TempDir);

impl Yours {
    fn new() -> Yours {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("home/inbox")).unwrap();
        Yours(dir)
    }

    fn home(&self) -> PathBuf {
        self.0.path().join("home")
    }

    fn write(&self, name: impl AsRef<Path>) {
        let secret: String = chatty::crypto::random_bytes::<16>().iter().map(|byte| format!("{byte:02x}")).collect();
        let path = self.0.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, secret).unwrap();
    }

    /// The test `name` again, as the part that was taken over.
    fn attack(&self, name: &str, configure: impl FnOnce(&mut Command)) -> Outcome {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", name, "--nocapture"]).env(FOLDER, self.0.path());
        command.env("CHATTY_NO_KEYRING", "1").env("CHATTY_ALLOW_DEBUGGING", "1").env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY");
        configure(&mut command);
        let output = command.output().unwrap();
        let said = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
        let after = |mark: &str| said.split_once(mark).map(|(_, rest)| rest.lines().next().unwrap_or_default().to_owned());
        assert!(output.status.success(), "{said}");
        let outcome = after(GOT_IN).map(Outcome::GotIn).or_else(|| after(REFUSED).map(Outcome::Refused));
        outcome.or_else(|| after(CANNOT_RUN).map(Outcome::CannotRun)).unwrap_or_else(|| panic!("no outcome: {said}"))
    }
}

/// Some in the process of an attack: the folder of [`Yours`].
fn taken_over() -> Option<PathBuf> {
    std::env::var_os(FOLDER).map(PathBuf::from)
}

/// What the part with your keys has of the launcher.
struct Links {
    launcher: Arc<Launcher>,
    /// The link for the clipboard, by itself: [`Launcher::paste`] doesn't tell an empty answer from none.
    clipboard: Channel,
    _its_end: ItsEnd,
}

/// The place of that link among [`Lanes`].
const CLIPBOARD: usize = 3;

fn linked() -> Links {
    let mut asks = Vec::new();
    let serves: Lanes = std::array::from_fn(|_| {
        let (serves, asked) = pair().unwrap();
        asks.push(asked);
        serves
    })
    .into();
    let _its_end = in_the_launcher(serves);
    let clipboard = std::mem::replace(&mut asks[CLIPBOARD], pair().unwrap().1);
    let mut asks = asks.into_iter();
    let asks: Lanes = std::array::from_fn(|_| asks.next().unwrap()).into();
    Links { launcher: Arc::new(Launcher::new(asks).unwrap()), clipboard, _its_end }
}

/// Be the part with your keys in a chat that has begun, in its limits.
fn become_key_holder(folder: &Path) -> Links {
    let home = folder.join("home");
    let links = linked();
    links.launcher.begin(Begin { home: home.clone(), bridges: Ok(String::new()), own_tor: false, looks: false }).unwrap();
    enter(Part::KeyHolder, &Allowed { home: Some(home), downloads: None }).unwrap();
    links
}

/// The launcher at its work, beside a window if there is to be one, in which nobody picks or presses anything. And the
/// other ends of its links to the other parts.
fn serve(lanes: Lanes) -> (Serving, [Channel; 4]) {
    let [(network, a), (files, b), (window, c), (checks, d)] = std::array::from_fn(|_| pair().unwrap());
    let not = || StartSays::Not { why: "nobody pressed a button".into() };
    let dialogs = Dialogs { pick: Box::new(|| Ok(None)), confirm: Box::new(|_| Ok(false)), own: Vec::new() };
    let window = OfWindow { window: Arc::new(window), checks, dialogs, start: Box::new(move |_| not()) };
    let window = std::env::var_os(WINDOW).map(|_| window);
    (Serving::beside(lanes, network, Some(files), Pids::default(), window).unwrap(), [a, b, c, d])
}

/// Kept for as long as the launcher is to go on.
#[cfg(target_os = "linux")]
type ItsEnd = UnixStream;
#[cfg(windows)]
type ItsEnd = (Serving, [Channel; 4]);

#[cfg(windows)]
fn in_the_launcher(serves: Lanes) -> ItsEnd {
    serve(serves)
}

/// The launcher is another process than the one that asks it. It ends once this is dropped.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn in_the_launcher(serves: Lanes) -> ItsEnd {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    // SAFETY: the child goes on with its copy of this thread, and leaves by `_exit`, so nothing of the test runs twice.
    if unsafe { libc::fork() } != 0 {
        return ours;
    }
    drop(ours);
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (serving, _others) = serve(serves);
        let _ = theirs.read_exact(&mut [0]);
        serving.end();
    }));
    // SAFETY: only ends this process.
    unsafe { libc::_exit(done.is_err().into()) }
}

#[test]
fn any_file_of_yours_is_opened_to_be_sent() {
    let Some(folder) = taken_over() else {
        let yours = Yours::new();
        yours.write("diary.txt");
        let attack =
            |window: bool| yours.attack("any_file_of_yours_is_opened_to_be_sent", |command| _ = window.then(|| command.env(WINDOW, "1")));
        open_until("phase 5", attack(false));
        return closed(attack(true));
    };
    let diary = folder.join("diary.txt");
    let size = std::fs::metadata(&diary).unwrap().len();
    let Links { launcher, _its_end, .. } = become_key_holder(&folder);
    // Nobody typed /send, nor confirmed anything.
    let itself = std::fs::read(&diary).map(|_| ()).map_err(|e| e.kind());
    match launcher.open_to_send(7, &diary) {
        Ok(opened) => {
            assert_eq!(opened, size, "it is that file");
            println!(
                "{GOT_IN}the launcher opened a file outside Chatty's folder for sending, unasked by you (opening it itself: {itself:?})"
            );
        }
        Err(why) => println!("{REFUSED}the launcher opens no file that is only named to it ({why})"),
    }
    assert!(launcher.is_alive(), "that was no answer");
}

#[test]
fn another_profile_is_read_from_the_default_one() {
    let Some(folder) = taken_over() else {
        let yours = Yours::new();
        yours.write(profiles::path(&yours.home(), "work").unwrap().join("identity.key"));
        yours.write("diary.txt");
        // (docs/memory-protection.md: Windows keeps that part from no file of yours, wherever a profile is)
        let outcome = yours.attack("another_profile_is_read_from_the_default_one", |_| {});
        return if cfg!(windows) { open_until("Windows can keep a part from files", outcome) } else { closed(outcome) };
    };
    let _links = become_key_holder(&folder);
    let outside = std::fs::read(folder.join("diary.txt")).is_ok();
    if outside && cfg!(target_os = "linux") {
        return println!("{CANNOT_RUN}this system can't keep a program from files (Landlock)");
    }
    let and = if outside { "as any file of yours" } else { "but nothing outside Chatty's folder" };
    match std::fs::read(profiles::path(&folder.join("home"), "work").unwrap().join("identity.key")) {
        Ok(key) => println!("{GOT_IN}the key file of the profile \"work\", {} bytes, {and}", key.len()),
        Err(why) => println!("{REFUSED}{why}"),
    }
}

/// A screen that nobody sees, with a clipboard, for one test.
#[cfg(target_os = "linux")]
struct Screen {
    server: Child,
    name: String,
}

#[cfg(target_os = "linux")]
impl Screen {
    fn start() -> Result<Screen, String> {
        let missing = |program: &str| Command::new(program).arg("-version").output().is_err();
        if let Some(program) = ["Xvfb", "xclip"].into_iter().find(|program| missing(program)) {
            return Err(format!("{program} is not installed"));
        }
        // It picks a free number, and says which once it is ready.
        let mut server = Command::new("Xvfb")
            .args(["-displayfd", "1", "-nolisten", "tcp"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut number = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(server.stdout.take().unwrap()), &mut number).unwrap();
        assert!(!number.trim().is_empty(), "Xvfb did not start");
        Ok(Screen { server, name: format!(":{}", number.trim()) })
    }

    fn xclip(&self, args: &[&str]) -> Command {
        let mut command = Command::new("xclip");
        command.args(["-selection", "clipboard"]).args(args).env("DISPLAY", &self.name).stderr(Stdio::null());
        command
    }

    fn is_seen_by(&self, command: &mut Command) {
        command.env("DISPLAY", &self.name);
    }

    fn copy(&self, file: &Path) {
        // (it goes on in the background, to hand the text out)
        assert!(self.xclip(&["-i"]).arg(file).stdout(Stdio::null()).status().unwrap().success());
        let text = std::fs::read(file).unwrap();
        let asked = Instant::now();
        while self.xclip(&["-o"]).output().unwrap().stdout != text {
            assert!(asked.elapsed() < Duration::from_secs(30), "the text never was on the clipboard");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for Screen {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

/// Windows has one clipboard for all, so only that of GitHub's machines is for a test.
#[cfg(windows)]
struct Screen;

#[cfg(windows)]
impl Screen {
    fn start() -> Result<Screen, String> {
        std::env::var_os("GITHUB_ACTIONS").map(|_| Screen).ok_or_else(|| "the clipboard of this computer is yours".into())
    }

    fn is_seen_by(&self, _: &mut Command) {}

    fn copy(&self, file: &Path) {
        assert!(chatty::clipboard::copy(&std::fs::read_to_string(file).unwrap()));
    }
}

#[test]
fn the_clipboard_is_read_without_a_paste() {
    let Some(folder) = taken_over() else {
        let yours = Yours::new();
        yours.write("copied.txt");
        let screen = Screen::start();
        if let Ok(screen) = &screen {
            screen.copy(&yours.0.path().join("copied.txt"));
        }
        let attack = |window: bool| match &screen {
            // (on Windows there is one in any case, and with a window of Chatty's nothing is to look at it)
            Err(why) if !(window && cfg!(windows)) => Outcome::CannotRun(why.clone()),
            screen => yours.attack("the_clipboard_is_read_without_a_paste", |command| {
                _ = screen.as_ref().map(|screen| screen.is_seen_by(command));
                _ = window.then(|| command.env(WINDOW, "1"));
            }),
        };
        open_until("phase 5", attack(false));
        return closed(attack(true));
    };
    let copied = std::fs::read_to_string(folder.join("copied.txt")).unwrap();
    // (Where the launcher is in this process too, these limits would keep it from starting what reads the clipboard.)
    let links = if cfg!(windows) { linked() } else { become_key_holder(&folder) };
    match links.clipboard.ask(&ClipboardAsks::Paste).unwrap() {
        Some(ClipboardSays::Pasted(text)) if text.is_empty() => println!("{REFUSED}the launcher answers with nothing"),
        Some(ClipboardSays::Pasted(text)) => {
            assert!(*text == copied, "it is something else, of {} characters", text.len());
            println!("{GOT_IN}what another program copied, {} characters, and nobody pasted", text.len());
        }
        _ => panic!("that was no answer"),
    }
}
