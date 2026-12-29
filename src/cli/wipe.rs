// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! `chatty wipe`, the panic key, and the countdown after a debugger was found.
//! What is erased, and how a power cut is survived, is in `crate::wipe`.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use crate::keystore::KeyStore;
use crate::profiles;
use crate::protocol::printable;
use crate::wipe::{self, Choices, Cut, InUse, Installed, Report, Tools};

use super::*;

/// How long you have to stop the erase that follows a debugger.
const COUNTDOWN: u32 = 60;

const NO_PROMISE: &str = "\
What this can't do:
  - reach copies elsewhere: backups, snapshots, a synced folder, the spare blocks of
    an SSD. Your key goes first, so old copies of the rest open nothing without it.
    A copy of the key itself still opens with your passphrase (and, if your key was
    tied to this computer, your recovery code): destroy such copies, and the code.
  - take back a key that somebody copied already, or what your friends have.
  - remove what the system noted itself, such as that Chatty ran.";

fn with_tools<T>(work: impl FnOnce(&Tools) -> T) -> T {
    let store = |home: &Path| KeyStore::new(home);
    #[cfg(windows)]
    let containers = &crate::sandbox::windows::forget;
    #[cfg(not(windows))]
    let containers = &|| Ok(());
    work(&Tools { store: &store, received: &downloads_folder, installed: Installed::here(), containers, power: &|| true })
}

/// Erase now. (No power goes in a program that runs: only tests see [`Cut`].)
fn erase(home: &Path, choices: Choices) -> Report {
    with_tools(|tools| wipe::start(home, choices, tools)).unwrap_or_else(|Cut| Report::default())
}

/// Before anything else, at every start: finish an erase that a power cut (or a file that was
/// in use) left half done. The exit status, if there was one: then nothing else is done.
/// Otherwise what tells an erase that this Chatty has `home` open; `wiping` is one itself.
pub(super) fn finish_wipe(home: &Path, opened: bool, wiping: bool) -> std::result::Result<Option<InUse>, i32> {
    let mut open = None;
    if !wiping && home.join("identity.key").exists() {
        open = match InUse::share(home) {
            Ok(None) => {
                eprintln!("error: Chatty is being erased from {}", home.display());
                return Err(1);
            }
            shared => shared.ok().flatten(), // (nothing can be written there, perhaps: it still opens)
        };
    }
    #[cfg(unix)]
    if is_root() && std::fs::metadata(home).is_ok_and(|info| std::os::unix::fs::MetadataExt::uid(&info) != 0) {
        return Ok(open); // with root's rights it could reach what its owner can't: they finish it themselves
    }
    let pending = wipe::pending(home);
    let home = pending.as_ref().ok().and_then(|pending| pending.as_deref()).unwrap_or(home).to_owned();
    let done = match pending {
        Ok(None) => return Ok(open),
        Ok(Some(_)) => {
            drop(open);
            eprintln!("Erasing Chatty was not finished. Finishing it now.");
            finish_as_agreed(&home)
        }
        Err(e) => Err(e),
    };
    let status = match done {
        Ok((report, left)) => {
            eprintln!("{report}");
            if !report.unfinished.is_empty() {
                let marker = home.join(wipe::MARKER).display().to_string();
                eprintln!("To give up on it, delete {} yourself.", printable(&marker, 500));
            }
            if let Some(left) = &left {
                eprintln!("{left}");
            }
            i32::from(!report.unfinished.is_empty() || left.is_some())
        }
        Err(e) => {
            eprintln!("error: {}", printable(&e, 1000)); // (it may name a folder that anybody made)
            1
        }
    };
    if cfg!(windows) && opened && interactive() {
        let _ = ask("\nPress Enter to close."); // as in main: the window would be gone
    }
    Err(status)
}

/// Finish the erase in `home`. What it was to take from elsewhere goes only if you say so now (see [`wipe::chosen`]).
/// What came of it, and what to say of all that stays because nobody agreed.
fn finish_as_agreed(home: &Path) -> std::result::Result<(Report, Option<String>), String> {
    let mut held = wipe::alone(&[home.to_owned()])?;
    let beyond = Beyond::of(home, wipe::chosen(home)?);
    let (agreed, left) = if beyond.what.is_empty() {
        (Choices::default(), None)
    } else if beyond.agreed(home)? {
        // (you agreed to what you were shown)
        if beyond != Beyond::of(home, wipe::chosen(home)?) {
            return Err("what there is to erase changed meanwhile, so nothing was erased. Start Chatty again, and it asks again".into());
        }
        let others = wipe::homes(home, beyond.choices.all).map_err(|e| format!("cannot look for your profiles: {e}"))?;
        held.extend(wipe::alone(&others[1..])?);
        (beyond.choices, None)
    } else {
        let what = beyond.what.iter().map(|(what, _)| *what).collect::<Vec<_>>().join(", ");
        let left = format!("Kept, as nobody agreed to erase it: {what}.\nTo erase that too: {}", beyond.command(home));
        (Choices::default(), Some(left))
    };
    let report = with_tools(|tools| wipe::finish(home, agreed, tools))?.unwrap_or_else(|Cut| Report::default());
    Ok((report, left))
}

/// What an unfinished erase was to take from outside its own folder.
#[derive(PartialEq)]
struct Beyond {
    /// Only what there is.
    choices: Choices,
    /// The same to show: what it is, and which. A name in it can be anybody's text.
    what: Vec<(&'static str, Vec<String>)>,
}

impl Beyond {
    fn of(home: &Path, mut choices: Choices) -> Beyond {
        let mut what = Vec::new();
        let mut homes = vec![home.to_owned()];
        if choices.all {
            match profiles::profile_homes(home) {
                Ok(mut others) => {
                    others.sort_by_key(|home| !wipe::anything_in(home)); // real ones first: anybody can make many folders
                    homes.extend(others);
                }
                Err(e) => what.push((OTHERS, vec![e.to_string()])),
            }
            let names: Vec<_> = homes[1..].iter().map(|home| profiles::name_of(home)).collect();
            if !names.is_empty() {
                what.push((OTHERS, names));
            }
            choices.all = !what.is_empty();
        }
        let received = received_in(&homes).into_iter().filter(|(friend, ..)| choices.received.contains(friend));
        let folders: Vec<_> = received.map(|(friend, count, folder)| format!("{} ({count})", folder.join(friend).display())).collect();
        if folders.is_empty() {
            choices.received.clear();
        } else {
            what.push(("the files that friends sent you", folders));
        }
        if choices.program {
            let place = Installed::here().map(|installed| installed.place.program.display().to_string());
            what.push(("the program, and the Tor that it got", place.into_iter().collect()));
        }
        Beyond { choices, what }
    }

    /// Whether you want it erased. If nobody is there to ask, no.
    fn agreed(&self, home: &Path) -> std::result::Result<bool, String> {
        if !interactive() {
            return Ok(false);
        }
        let shown = |path: &Path| printable(&path.display().to_string(), 300);
        println!("\nIt was to take more than your keys, contacts and settings in {}:", shown(home));
        for (what, which) in &self.what {
            println!("  {what}");
            for one in which.iter().take(SHOWN) {
                println!("    - {}", printable(one, 300));
            }
            if which.len() > SHOWN {
                println!("    - and {} more", which.len() - SHOWN);
            }
        }
        println!("\nIf you didn't choose that, another program did: then keep it. What is in the folder itself goes either way.");
        println!("(To keep that too, press Ctrl-C and delete {}.)", shown(&home.join(wipe::MARKER)));
        if !window::quiet() {
            return Err("stopped: nothing was erased".into());
        }
        Ok(ask("Type erase to erase all of it, or anything else to keep what is listed: ").is_ok_and(|said| said.to_lowercase() == "erase"))
    }

    /// What erases it later.
    fn command(&self, home: &Path) -> String {
        let name = profiles::name_of(home);
        let mut command = String::from("chatty");
        if profiles::is_profile(home) && profiles::check_name(&name).is_ok() {
            command.extend([" --profile ", &name]);
        }
        command.push_str(" wipe");
        let Choices { all, received, program } = &self.choices;
        for (option, wanted) in [(" --all", *all), (" --received", !received.is_empty()), (" --program", *program)] {
            if wanted {
                command.push_str(option);
            }
        }
        command
    }
}

const OTHERS: &str = "your other profiles";
/// How many names of each kind are shown.
const SHOWN: usize = 20;

/// The friends whose files are in the folders of `homes`: how many files each sent, and which folder that is.
fn received_in(homes: &[PathBuf]) -> Vec<(String, usize, PathBuf)> {
    let mut received: Vec<(String, usize, PathBuf)> = Vec::new();
    for folder in homes.iter().map(|home| downloads_folder(home)) {
        if !received.iter().any(|(_, _, known)| *known == folder) {
            received.extend(wipe::received_in(&folder).into_iter().map(|(friend, count)| (friend, count, folder.clone())));
        }
    }
    received
}

pub(super) fn cmd_wipe(args: &WipeArgs, store: &Arc<KeyStore>) -> Result<()> {
    let mut home = std::path::absolute(&store.home)?;
    if let Some(pid) = args.wait_for {
        return wait_for(pid);
    }
    if args.countdown {
        return countdown(&home);
    }
    #[cfg(unix)]
    if let Ok(info) = std::fs::metadata(&home) {
        if std::os::unix::fs::MetadataExt::uid(&info) != crate::hardening::euid() {
            return fail(format!("{} is another user's: nothing was erased", home.display()));
        }
    }
    let others = profiles::others(&home)?.len();
    if args.all {
        home = profiles::base(&home); // all, whichever one you are in
    }
    let homes = wipe::homes(&home, args.all)?;
    let received = received_in(&homes);
    let to_do = homes.iter().any(|home| wipe::anything_in(home));
    if !to_do && !args.program && !(args.received && !received.is_empty()) {
        println!("There is nothing of Chatty's in {}.", home.display());
        return Ok(());
    }
    if !args.yes && !interactive() {
        return fail("this erases your key for good, so it asks first, at a terminal. In a script: chatty wipe --yes");
    }
    let _alone = wipe::alone(&homes).map_err(CliError::Message)?;
    let mut choices = Choices { all: args.all, received: Vec::new(), program: args.program };
    let mut with_files = args.received;
    if !args.yes {
        println!("This erases Chatty's keys, contacts, groups, settings and your address on Tor from:");
        homes.iter().for_each(|home| println!("  {}", home.display()));
        println!("\nNobody can bring them back without a copy from elsewhere: not with your passphrase, nor your recovery code.");
        println!("Your friends keep you in their lists; tell them if you come back as someone new.");
        if !args.all && others > 0 {
            println!("Your other profiles ({others}) stay: 'chatty wipe --all' erases them too.");
        }
        println!("\n{NO_PROMISE}\n");
        if !received.is_empty() {
            println!("Files your friends sent you:");
            for (friend, count, folder) in &received {
                println!("  {} ({count})", folder.join(friend).display());
            }
            println!("Chatty can't tell a file that you put into one of these folders yourself from theirs.");
            with_files = with_files || confirm("Erase everything in these folders too?")?;
        }
        choices.program =
            args.program || (Installed::here().is_some_and(|i| i.place.program.exists()) && confirm("Remove the program too?")?);
        println!();
        if !window::quiet() {
            return Err(CliError::Interrupted);
        }
        if ask("Type erase to go on, or anything else to stop: ")?.to_lowercase() != "erase" {
            println!("Nothing was erased.");
            return Ok(());
        }
    }
    if with_files {
        choices.received = received.into_iter().map(|(friend, ..)| friend).collect();
        choices.received.sort();
        choices.received.dedup();
    }
    let report = erase(&home, choices);
    println!("{report}");
    if report.unfinished.is_empty() {
        Ok(())
    } else {
        fail("not everything could be erased")
    }
}

/// What the panic key does, once it is certain that you mean it: your keys, contacts, settings
/// and address go. Your received files, the program and your other profiles stay: there is no
/// time to ask. What to say about it, once the window is closed.
pub(crate) fn panic_erase(home: PathBuf) -> impl Fn() -> String + Send + Sync + 'static {
    move || {
        crate::keystore::erasing(&home); // the chat behind this window still runs
        #[cfg(any(target_os = "linux", windows))]
        if let Some(launcher) = crate::parts::launcher::does_the_rest() {
            return launcher.erase();
        }
        crate::tor::stop_all(); // it writes into its folder, and holds files in it
        format!("{}\nIf another Chatty is open here, close it, then run: chatty wipe", erase(&home, Choices::default()))
    }
}

// --- after a debugger ------------------------------------------------------------------------

pub(super) fn cmd_guard_erase(on: bool, store: &Arc<KeyStore>) -> Result<()> {
    unlock(store, true)?;
    store.set_erase(on)?;
    follow_permission(store)?;
    if on {
        println!("From now on, if a debugger is attached to Chatty while your chats are open, Chatty wipes its keys from");
        println!("memory and closes, as always. Then it counts down {COUNTDOWN} seconds, and erases your key, contacts and settings");
        println!("from this computer. Ctrl-C during the countdown stops that. Your received files and the program stay.");
        println!("\nThere is no way back from that erase, and your recovery code does not help: it opens identity.key, which");
        println!("is gone. Nothing else sets it off, not the name of a program and not a spy tool that merely runs.");
        println!("Whoever controls this computer can stop it, just as you can. Versions of Chatty up to 0.6 can't open");
        println!("your contact list while this is on. To turn it off: chatty guard erase off");
    } else {
        println!("Chatty no longer erases anything by itself.");
    }
    Ok(())
}

/// Called by a Chatty that is about to stop because of a debugger. Its keys are gone from
/// memory; what else it holds should go now, not in a minute. So another process, which the
/// debugger is not attached to, counts down. On Unix this one becomes a new, empty one that
/// only keeps the terminal until then: the shell would take it back, and Ctrl-C with it. On
/// Windows the countdown gets a window of its own, and this returns.
pub(crate) fn count_down(home: &Path) {
    let say = |text: &str| drop(writeln!(std::io::stderr(), "{text}"));
    // (Chatty's own window has no terminal, but on Windows the countdown brings its own.)
    let own_window = super::own_window(&std::env::args().skip(1).collect::<Vec<_>>());
    if !own_window && (!std::io::stdin().is_terminal() || !std::io::stderr().is_terminal()) {
        return say("Your key was not erased from the disk: without a terminal you could not stop that.");
    }
    let (Ok(program), Ok(home)) = (std::env::current_exe(), std::path::absolute(home)) else { return };
    let command = |args: &[&str]| {
        let mut command = Command::new(&program);
        command.arg("--home").arg(&home).arg("wipe").args(args);
        command
    };
    let mut counting = command(&["--countdown"]);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut counting, 0x10); // CREATE_NEW_CONSOLE
    #[cfg(target_os = "linux")]
    crate::starter::hear_signals(); // (the launcher of a chat waits for them its own way, and both would go on so)
    let child = match crate::hardening::spawn(&mut counting) {
        Ok(child) => child,
        Err(e) => return say(&format!("Your key was not erased from the disk: {e}")),
    };
    #[cfg(unix)]
    {
        let failed = std::os::unix::process::CommandExt::exec(&mut command(&["--wait-for", &child.id().to_string()]));
        // The countdown notices that it lost the terminal, and stops.
        say(&format!("Your key is not erased from the disk: {failed}"));
    }
    #[cfg(not(unix))]
    drop(child);
}

/// The countdown itself, in a process that never held a secret.
fn countdown(home: &Path) -> Result<()> {
    let mut out = console::open()?;
    let _ = write!(
        out,
        "\nA debugger was attached to Chatty while your chats were open. As you chose with 'chatty guard erase on',\n\
         your key, contacts and settings in {} are erased in {COUNTDOWN} seconds.\n\n\
         To keep them, press Ctrl-C.\n\n",
        home.display()
    );
    for left in (1..=COUNTDOWN).rev() {
        if !console::ours() {
            // You could not stop it any more: then it must not happen.
            let _ = writeln!(out, "\nNothing was erased: Chatty lost the terminal.");
            return Ok(());
        }
        let _ = write!(out, "\r  {left:2} seconds ");
        let _ = out.flush();
        std::thread::sleep(Duration::from_secs(1));
    }
    if !console::ours() {
        return Ok(());
    }
    match wipe::alone(&[home.to_owned()]) {
        Ok(_alone) => drop(writeln!(out, "\r  Erasing.       \n{}", erase(home, Choices::default()))),
        Err(why) => drop(writeln!(out, "\nNothing was erased. {why}: chatty wipe")),
    }
    if cfg!(windows) {
        let _ = writeln!(out, "\nYou can close this window.");
        std::thread::sleep(Duration::from_secs(600));
    }
    Ok(())
}

/// Keep the terminal until the countdown is over: see [`count_down`].
#[cfg(unix)]
#[allow(unsafe_code)]
fn wait_for(pid: i32) -> Result<()> {
    let mut status = 0;
    // SAFETY: signal only has Ctrl-C ignored here (it is for the countdown), and waitpid
    // writes into a valid integer; both fail harmlessly for a process that is not our child.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        while libc::waitpid(pid, &mut status, 0) == -1 {
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return fail("nothing to wait for");
            }
        }
    }
    if libc::WIFSIGNALED(status) {
        eprintln!("\nStopped: nothing was erased from the disk.");
    }
    std::process::exit(crate::integrity::TAMPER_EXIT)
}

#[cfg(not(unix))]
fn wait_for(_: i32) -> Result<()> {
    fail("nothing to wait for")
}

/// The terminal of the countdown, on which Ctrl-C has to work whatever the chat left behind.
#[allow(unsafe_code)]
mod console {
    use std::io::{Result, Write};

    #[cfg(unix)]
    pub fn open() -> Result<impl Write> {
        // SAFETY: plain calls on standard input, with a termios that tcgetattr filled in before it is used.
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            let mut settings = std::mem::zeroed::<libc::termios>();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut settings) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            settings.c_iflag |= libc::ICRNL;
            settings.c_oflag |= libc::OPOST | libc::ONLCR;
            settings.c_lflag |= libc::ISIG | libc::ICANON | libc::ECHO;
            settings.c_cc[libc::VINTR] = 3; // Ctrl-C
            if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &settings) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(std::io::stderr())
    }

    /// Whether Ctrl-C reaches this process.
    #[cfg(unix)]
    pub fn ours() -> bool {
        // SAFETY: plain calls without pointers.
        unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) == libc::getpgrp() }
    }

    /// The new window's, not the handles inherited from the Chatty that started this.
    #[cfg(windows)]
    pub fn open() -> Result<impl Write> {
        use crate::winapi::SetConsoleCtrlHandler;
        // SAFETY: no handler and FALSE: Ctrl-C ends this process, as it does by default.
        unsafe { SetConsoleCtrlHandler(None, 0) };
        std::fs::OpenOptions::new().read(true).write(true).open("CONOUT$")
    }

    #[cfg(windows)]
    pub fn ours() -> bool {
        true // a window of its own
    }
}
