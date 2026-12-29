// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! The one agreement that turns everything on. Opening Chatty the first time shows one page: what is
//! protected, and what stops working for it. Enter says yes, and your system asks for your password:
//! Chatty's program is locked (`chatty guard lock`) and, where the system can run it, its kernel guard
//! loads at every start (`chatty guard install --boot`). It also covers what needs no administrator:
//! looking for spy tools and devices, and Chatty's place among your programs. That comes before your
//! name and passphrase, so your keys are only ever in a Chatty that is protected.
//!
//! What you answered is in your signed store once you have one. Until then a note keeps it, which any
//! program of yours can write: so it only spares you the question, and turns nothing off.

use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::app::Guard;
use crate::hardening::harden_process;
use crate::keystore::Protection;
use crate::{guard, install, lockdown};

use super::*;

/// What is not on yet, and needs an administrator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Missing {
    Lock,
    /// The kernel guard, which locks the program too.
    Guard,
}

impl Missing {
    fn here() -> Option<Missing> {
        let guard_can_run = guard::unsupported_reason().is_none() && guard::status() == guard::Status::Off;
        let locked = lockdown::locked();
        let closed = locked.as_deref().is_some_and(lockdown::closed);
        Self::of(locked.is_some(), lockdown::running_locked(), closed, guard_can_run)
    }

    fn of(locked: bool, running_locked: bool, closed: bool, guard_can_run: bool) -> Option<Missing> {
        match (locked, running_locked) {
            // Some other copy than the locked one: what is locked stays as it is.
            (true, false) => None,
            _ if guard_can_run => Some(Missing::Guard),
            (true, true) if closed => None,
            _ => Some(Missing::Lock),
        }
    }

    /// What to call it, for a person.
    fn names(self, running_locked: bool) -> Vec<String> {
        let locked = (!running_locked || self == Missing::Lock).then(|| "its locked program".to_owned());
        let guard = (self == Missing::Guard).then(|| "its kernel guard".to_owned());
        locked.into_iter().chain(guard).collect()
    }

    fn command(self, starts_services: bool) -> &'static [&'static str] {
        match self {
            Missing::Lock => &["guard", "lock", "--yes"],
            Missing::Guard if starts_services => &["guard", "install", "--yes", "--boot"],
            Missing::Guard => &["guard", "install", "--yes"],
        }
    }
}

const PROTECTED: &str = "\
Chatty protects itself on this computer. One yes turns all of it on:

- It looks at the programs running on this computer for spy tools, and at the devices
  connected to it, while it is open. What it sees stays here.";

const LOCKED: &str = "\
- Its program moves to a folder that only an administrator can change, so malware
  can't swap it for a fake that asks for your passphrase, or get into it as it starts.";

const GUARDED: &str = "\
- Its kernel guard loads now and at every start of this computer: no other program,
  even an administrator's, can then debug Chatty or open its memory.";

const INSTALLED: &str = "\
- It has its place among your programs: you start it from the menu, or with: chatty";

/// The page: what is protected, and what that costs.
fn page(missing: Option<Missing>, install: bool) -> String {
    let mut text = PROTECTED.to_owned();
    for (line, shown) in [(LOCKED, missing.is_some()), (GUARDED, missing == Some(Missing::Guard)), (INSTALLED, install)] {
        if shown {
            text += "\n";
            text += line;
        }
    }
    text += "\n\nWhat stops working: next to a debugger or a memory tool, Chatty locks or closes.";
    if missing == Some(Missing::Guard) {
        text += "\nTools that profile every program at once (perf record -a -g) no longer run.";
    }
    if missing.is_some() {
        text += "\n\nYour system asks for your password now, and again for each new version of Chatty.\nChatty never sees that password.";
    }
    text + "\n\n'chatty guard' shows what is on, and 'chatty guard off' turns it off.\n"
}

/// What you answered in this process.
static ANSWER: Mutex<Option<bool>> = Mutex::new(None);

/// What you answered, if this Chatty or the one that started it asked. Not what the note says: any
/// program of yours can have written that.
pub(super) fn agreed() -> Option<bool> {
    *ANSWER.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a Chatty that you said yes to starts the locked one with, before anything else.
pub(crate) const AGREED: &str = "--agreed";

/// Take [`AGREED`] off what Chatty was started with.
pub(super) fn hear_answer(arguments: &mut Vec<String>) {
    if without_answer(arguments) {
        *ANSWER.lock().unwrap_or_else(|e| e.into_inner()) = Some(true);
    }
}

/// Take out the word that says so, if it is there.
pub(super) fn without_answer(arguments: &mut Vec<String>) -> bool {
    let answered = arguments.first().is_some_and(|first| first == AGREED);
    if answered {
        arguments.remove(0);
    }
    answered
}

/// Chatty Guard as it is before your keys are open, for the first page.
pub(super) fn guard_so_far() -> Guard {
    if agreed() != Some(true) {
        return Guard::Off;
    }
    match missing_here() {
        None => Guard::On(None),
        Some(missing) => Guard::Partly(missing.names(lockdown::running_locked())),
    }
}

fn missing_here() -> Option<Missing> {
    if is_root() {
        None // (root's Chatty is not where a lock leads you to)
    } else {
        Missing::here()
    }
}

/// What turning it on takes here.
pub(super) fn guard_takes() -> own::Takes {
    let missing = missing_here();
    own::Takes { permission: missing.is_some(), kernel: missing == Some(Missing::Guard) }
}

/// You chose Enable, in Chatty's own window: turn on what needs no permission, and ask for the rest. True: Chatty restarts now.
pub(super) fn agree_in_window(store: &KeyStore) -> std::result::Result<bool, String> {
    answered(true);
    if store.exists() {
        look_from_now_on(store);
    }
    crate::integrity::watch_others(true);
    if missing_here().is_none() {
        return Ok(false);
    }
    enable_guard()
}

/// Have the system's part of Chatty Guard done, with an administrator's permission. True: Chatty restarts as the locked
/// program. It may take as long as you take to answer. An error: why it is not done.
fn enable_guard() -> std::result::Result<bool, String> {
    #[cfg(any(target_os = "linux", windows))]
    if let Some(launcher) = crate::parts::launcher() {
        return launcher.guard(true);
    }
    Err("nothing here can ask for that permission".into())
}

/// Do what you just answered, in your (unlocked) signed store. Once: what you choose after that stays.
pub(super) fn follow_answer(store: &KeyStore) -> Result<()> {
    static DONE: AtomicBool = AtomicBool::new(false);
    match agreed() {
        Some(true) if !DONE.swap(true, Ordering::SeqCst) => Ok(turn_on(store)?),
        // (What was on in a Chatty you use already stays on: a no is to more, not to that.)
        Some(false) if store.protection()?.agreed != Some(false) => Ok(store.change_protection(|chosen| chosen.agreed = Some(false))?),
        _ => Ok(()),
    }
}

/// All that the page promises and your store decides.
pub(super) fn turn_on(store: &KeyStore) -> std::result::Result<(), KeyStoreError> {
    store.change_protection(|chosen| {
        let usual = Protection::default();
        (chosen.agreed, chosen.cover) = (Some(true), true);
        // A time that you chose stays: it only must not be "never".
        for (time, usual) in [(&mut chosen.lock_after, usual.lock_after), (&mut chosen.clear_after, usual.clear_after)] {
            if *time == 0 {
                *time = usual;
            }
        }
    })?;
    if !store.watch()? {
        store.set_watch(true)?;
    }
    if !store.devices()? {
        store.set_devices(true)?;
    }
    Ok(())
}

/// Here once you were asked. (Empty: by a Chatty before 0.8, which asked about less.)
fn note() -> Option<PathBuf> {
    Some(install::data()?.join("protection-asked"))
}

fn noted() -> Option<String> {
    let note = note().filter(|note| note.exists())?;
    let mut text = Vec::new();
    if note.is_file() {
        let _ = std::fs::File::open(note).and_then(|file| file.take(16).read_to_end(&mut text));
    }
    Some(String::from_utf8_lossy(&text).trim().to_owned())
}

fn answered(yes: bool) {
    *ANSWER.lock().unwrap_or_else(|e| e.into_inner()) = Some(yes);
    // Without the note you are asked again the next time, which does no harm.
    if let Some(note) = note() {
        let _ = note.parent().map(std::fs::create_dir_all);
        // (put in its place: whatever is there now, such as a pipe that nobody reads, is not opened)
        let _ = crate::keystore::write_private(&note, if yes { b"yes\n" } else { b"no\n" });
    }
}

/// Whether to ask. One that is set up does once: what is missing, its chat says each time. A new one does
/// unless you said yes and its program is locked: then whoever wrote that note, only an administrator can have
/// done the rest. (Its kernel guard can fail to load. The chat says so; asking again would not help.)
fn to_ask(set_up: bool, noted: Option<&str>, unlocked: bool) -> bool {
    match noted {
        None => true,
        Some("yes") => !set_up && unlocked,
        Some(_) => !set_up,
    }
}

/// Ask a person who opens Chatty, once. With a yes, Chatty goes on as the protected program.
pub(super) fn offer_protection(store: &KeyStore) {
    let set_up = store.exists();
    let missing = missing_here();
    if !interactive() || !to_ask(set_up, noted().as_deref(), missing.is_some() && !lockdown::running_locked()) {
        return;
    }
    // Closed to your other programs before you see it: no one else answers it, or changes what it says.
    crate::integrity::watch_others(false); // not before you agreed
    harden_process();
    println!("{}", page(missing, !install::installed()));
    let yes = confirm_default_yes("Turn on protection?");
    answered(yes);
    println!();
    if set_up {
        if yes {
            look_from_now_on(store);
        }
        crate::integrity::watch_others(true); // as your signed store says, once it is open
    }
    if !yes {
        println!("Not now. To do it later: chatty guard on\n");
        return;
    }
    let Some(missing) = missing else { return };
    let was_open = running_open();
    if let Err(why) = protect(missing) {
        let what = if lockdown::running_locked() { "Its kernel guard is not loaded" } else { "Chatty's program is not locked" };
        println!("{what}{why}. Chatty goes on without. To try again: chatty guard on\n");
        if !lockdown::running_locked() {
            return;
        }
    }
    go_on_locked(std::env::args_os().skip(1).collect(), was_open && !running_open());
}

/// Have the system's part done, with your password. The error says why not, to follow "not protected".
fn protect(missing: Missing) -> std::result::Result<(), String> {
    let done = run_guard(missing.command(std::path::Path::new("/run/systemd/system").exists()));
    let Some(locked) = lockdown::locked().filter(|_| done.is_ok() || !lockdown::running_locked()) else {
        return Err(done.err().map(|e| format!(" ({e})")).unwrap_or_default());
    };
    if let Some(Err(e)) = install::Place::here().map(|place| place.lead_to(&locked)) {
        eprintln!("warning: {e}. The protected Chatty is {}", locked.display());
    }
    println!("Chatty is now {}, and only an administrator can change it.\n", locked.display());
    if let (Missing::Guard, Err(e)) = (missing, done) {
        eprintln!("warning: its kernel guard is not loaded ({e}). To try again: chatty guard on");
    }
    Ok(())
}

/// Whether this is the locked program, but not closed to your other programs yet.
fn running_open() -> bool {
    lockdown::running_locked() && !lockdown::program().is_some_and(|program| lockdown::closed(&program))
}

/// Go on as the locked program, if this is not it, or was still open as it started. It hears of your yes.
/// Returns if it can't be started.
///
/// `closed_since`: this is the locked one, and its program was closed only while it ran. (Not merely whether it
/// was open as it started: where the next one is too, that would go on for ever.)
fn go_on_locked(arguments: Vec<std::ffi::OsString>, closed_since: bool) {
    #[cfg(unix)]
    if let Some(locked) = lockdown::locked().filter(|_| !lockdown::running_locked() || closed_since) {
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(&locked).arg(AGREED).args(arguments).exec(); // returns only if it failed
        eprintln!("warning: cannot start it ({e}). It starts the next time you open Chatty");
    }
    #[cfg(not(unix))]
    let _ = (arguments, closed_since);
}

/// Run a `chatty guard` command in a process of its own: it goes on in fresh memory, and ends there.
fn run_guard(command: &[&str]) -> Result<()> {
    // On Linux this is the program that is running, whatever is in its file by now.
    let own = if cfg!(target_os = "linux") { PathBuf::from("/proc/self/exe") } else { std::env::current_exe()? };
    // Its questions and errors are shown; what it did is said here.
    let mut chatty = std::process::Command::new(own);
    finished(crate::hardening::spawn(chatty.args(command).stdout(std::process::Stdio::null()))?.wait()?)
}

/// `chatty guard on`: the same page, at any time, and everything on that is off.
pub(super) fn cmd_guard_on(yes: bool, store: &Arc<KeyStore>) -> Result<()> {
    harden_process();
    let missing = missing_here();
    if !yes {
        println!("{}", page(missing, !install::installed()));
        if !interactive() {
            return fail("nothing was changed: without a terminal, agree with: chatty guard on --yes");
        }
        if !confirm_default_yes("Turn on protection?") {
            println!("Nothing changed.");
            return Ok(());
        }
    }
    answered(true);
    if let Some(missing) = missing {
        let again = || in_this_home(store).into_iter().chain(["guard", "on", "--yes"].map(Into::into)).collect();
        let was_open = running_open();
        match protect(missing) {
            Ok(()) => go_on_locked(again(), was_open && !running_open()),
            Err(why) if lockdown::running_locked() => {
                eprintln!("warning: the kernel guard is not loaded{why}");
                go_on_locked(again(), was_open && !running_open()); // where its program was only closed now
            }
            Err(why) => eprintln!("warning: Chatty's program is not locked{why}"),
        }
    }
    if store.exists() {
        look_from_now_on(store);
        unlock(store, true)?; // it is in your signed store: only your passphrase changes that
    }
    let off = crate::layers::missing(store);
    if off.is_empty() {
        println!("Protection: full. 'chatty guard' shows what is on.");
    } else {
        println!("What can be on without more from you is on. Still missing:");
        off.iter().for_each(|layer| println!("- {layer}"));
    }
    Ok(())
}

/// What has another `chatty` use the same folder.
fn in_this_home(store: &KeyStore) -> [std::ffi::OsString; 2] {
    ["--home".into(), store.home.clone().into()]
}

/// `chatty guard off`: what the page turned on, off again.
pub(super) fn cmd_guard_off(store: &Arc<KeyStore>) -> Result<()> {
    println!("This turns off what 'chatty guard on' turns on: the locked program, the kernel guard, and the look at");
    println!("other programs and devices. Malware on this computer can then reach your keys more easily.");
    if store.exists() {
        unlock(store, true)?;
        store.change_protection(|chosen| chosen.agreed = Some(false))?;
        store.set_watch(false)?;
        store.set_devices(false)?;
        follow_permission(store)?;
    } else if !confirm("Turn protection off?")? {
        println!("Nothing changed.");
        return Ok(());
    }
    if guard::status().loaded() || std::path::Path::new(BOOT_UNIT).exists() {
        run_guard(&["guard", "remove", "--yes"])?;
    }
    if lockdown::locked().is_some() {
        run_guard(&["guard", "lock", "--undo", "--yes"])?;
    }
    answered(false);
    println!("Protection is off. To turn it on again: chatty guard on");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_can_be_on_is_offered_and_another_copy_is_left_alone() {
        assert_eq!(Missing::of(false, false, false, true), Some(Missing::Guard));
        assert_eq!(Missing::of(false, false, false, false), Some(Missing::Lock));
        assert_eq!(Missing::of(true, true, true, true), Some(Missing::Guard));
        assert_eq!(Missing::of(true, true, true, false), None);
        assert_eq!(Missing::of(true, true, false, false), Some(Missing::Lock), "everyone can read it");
        assert_eq!(Missing::of(true, false, true, true), None);
    }

    #[test]
    fn a_new_chatty_asks_unless_you_said_yes_and_one_in_use_asks_once() {
        for (set_up, noted, complete, incomplete) in [
            (false, None, true, true),
            (false, Some("yes"), false, true),
            (false, Some("no"), true, true),
            (false, Some(""), true, true),
            (true, None, true, true),
            (true, Some("yes"), false, false),
            (true, Some("no"), false, false),
            (true, Some(""), false, false),
        ] {
            assert_eq!(to_ask(set_up, noted, false), complete, "{set_up} {noted:?}");
            assert_eq!(to_ask(set_up, noted, true), incomplete, "{set_up} {noted:?}");
        }
    }

    #[test]
    fn the_page_says_what_is_protected_and_what_stops_working() {
        let all = page(Some(Missing::Guard), true);
        for part in [
            "spy tools",
            "devices",
            "administrator",
            "kernel guard",
            "among your programs",
            "What stops working",
            "perf",
            "password now, and again for each new version",
        ] {
            assert!(all.contains(part), "{part}: {all}");
        }
        assert!(all.lines().all(|line| line.len() <= 95) && all.lines().count() < 24, "{all}");
        let little = page(None, false);
        assert!(!little.contains("password") && !little.contains("perf"), "{little}");
    }
}
