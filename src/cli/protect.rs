// Copyright (c) 2026 Symantas. All rights reserved. See the file LICENSE.

//! What needs administrator rights is on by default too: opening Chatty the
//! first time offers to lock its program (`chatty guard lock`) and, where the
//! system can run it, to load the kernel guard at every start (`chatty guard
//! install --boot`). Enter says yes, and your system asks for your password.
//! That comes before your name and passphrase, so your keys are only ever in a
//! Chatty that is protected.

use std::path::PathBuf;

use crate::{guard, install, lockdown};

use super::*;

/// What is not on yet, and can be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Missing {
    Lock,
    /// The kernel guard, which locks the program too.
    Guard,
}

impl Missing {
    fn here() -> Option<Missing> {
        let guard_can_run = guard::unsupported_reason().is_none() && guard::status() == guard::Status::Off;
        Self::of(lockdown::locked().is_some(), lockdown::running_locked(), guard_can_run)
    }

    fn of(locked: bool, running_locked: bool, guard_can_run: bool) -> Option<Missing> {
        match (locked, running_locked) {
            // Some other copy than the locked one: what is locked stays as it is.
            (true, false) => None,
            _ if guard_can_run => Some(Missing::Guard),
            (true, true) => None,
            _ => Some(Missing::Lock),
        }
    }

    fn command(self, starts_services: bool) -> &'static [&'static str] {
        match self {
            Missing::Lock => &["guard", "lock", "--yes"],
            Missing::Guard if starts_services => &["guard", "install", "--yes", "--boot"],
            Missing::Guard => &["guard", "install", "--yes"],
        }
    }
}

/// Here once you were asked: an answer counts from then on, also a no.
fn asked() -> Option<PathBuf> {
    Some(install::data()?.join("protection-asked"))
}

/// Offer what is missing, once, to a person who opens Chatty. With a yes, Chatty goes on as the protected program.
pub(super) fn offer_protection() {
    let Some(note) = asked() else { return };
    if !interactive() || is_root() || note.exists() {
        return;
    }
    let Some(missing) = Missing::here() else { return };
    // Without the note you would be asked each time.
    let noted = note.parent().is_some_and(|folder| std::fs::create_dir_all(folder).is_ok()) && std::fs::write(&note, b"").is_ok();
    if !noted {
        return;
    }
    println!("Chatty protects itself on this computer:\n");
    println!("- Its program moves to a folder that only an administrator can change, so malware");
    println!("  can't swap it for a fake that asks for your passphrase.");
    if missing == Missing::Guard {
        println!("- Its kernel guard loads now and at every start of this computer: no other program,");
        println!("  even an administrator's, can then debug Chatty or open its memory. Tools that profile");
        println!("  every program at once (perf record -a -g) will no longer work.");
    }
    println!("\nYour system asks for your password now, and again for each new version of Chatty.");
    println!("Chatty never sees that password. 'chatty guard' shows what is on.\n");
    if !confirm_default_yes("Protect Chatty?") {
        println!("Not now. To do it later: chatty {}\n", missing.command(false)[..2].join(" "));
        return;
    }
    let done = protect(missing);
    let Some(locked) = lockdown::locked().filter(|_| done.is_ok() || !lockdown::running_locked()) else {
        let why = done.err().map(|e| format!(" ({e})")).unwrap_or_default();
        println!(
            "Chatty is not protected this way{why}. It goes on without. To try again: chatty {}\n",
            missing.command(false)[..2].join(" ")
        );
        return;
    };
    if let Some(Err(e)) = install::Place::here().map(|place| place.lead_to(&locked)) {
        eprintln!("warning: {e}. The protected Chatty is {}", locked.display());
    }
    println!("Chatty is now {}, and only an administrator can change it.\n", locked.display());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(&locked).args(std::env::args_os().skip(1)).exec(); // returns only if it failed
        eprintln!("warning: cannot start it ({e}). It starts the next time you open Chatty");
    }
}

/// In a process of its own, as nobody could have looked into it yet (see `go_on_in_fresh_memory`).
fn protect(missing: Missing) -> Result<()> {
    // On Linux this is the program that is running, whatever is in its file by now.
    let own = if cfg!(target_os = "linux") { PathBuf::from("/proc/self/exe") } else { std::env::current_exe()? };
    let starts_services = std::path::Path::new("/run/systemd/system").exists();
    // Its questions and errors are shown; what it did is said here.
    let status = std::process::Command::new(own).args(missing.command(starts_services)).stdout(std::process::Stdio::null()).status()?;
    finished(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_can_be_on_is_offered_and_another_copy_is_left_alone() {
        assert_eq!(Missing::of(false, false, true), Some(Missing::Guard));
        assert_eq!(Missing::of(false, false, false), Some(Missing::Lock));
        assert_eq!(Missing::of(true, true, true), Some(Missing::Guard));
        assert_eq!(Missing::of(true, true, false), None);
        assert_eq!(Missing::of(true, false, true), None);
    }
}
